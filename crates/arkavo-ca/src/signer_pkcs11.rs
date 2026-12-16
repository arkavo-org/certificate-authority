//! PKCS#11 HSM ML-DSA signer backend (`pkcs11`).
//!
//! Enforces pure ML-DSA (`CKM_ML_DSA`) with an empty context, verifies exact
//! [`MlDsaLevel::signature_len`] and signature validity against the token's
//! public key on startup and on every sign call, requires non-extractable &
//! sensitive private key attributes (`CKA_EXTRACTABLE=false`, `CKA_SENSITIVE=true`,
//! `CKA_SIGN=true`, matching `CKA_PARAMETER_SET`), shares one initialized
//! `Pkcs11` module context per path so CA cosigner and Log Operator can coexist
//! on the same HSM token, and never exports private key material.

use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use arkavo_ca_api::{MlDsaKey, MlDsaLevel, MlDsaPublicKey};
use serde::{Deserialize, Serialize};

use crate::signer::{Signer, SignerError, SignerRole};

/// Domain-separated startup self-test prefix proving the private key handle
/// pairs cryptographically with the advertised public key before serving.
const STARTUP_SELF_TEST_PREFIX: &[u8] = b"arkavo-ca-pkcs11-startup-self-test-v1\0";

/// Configuration for opening a PKCS#11 ML-DSA signing key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pkcs11Config {
    /// Path to the PKCS#11 provider shared library (e.g., `/usr/lib/softhsm/libsofthsm2.so`).
    /// The CA user must not be able to change it, its directory, or a symlink to it.
    pub module_path: PathBuf,
    /// Optional numeric slot ID (alternative to `token_label`).
    #[serde(default)]
    pub slot_id: Option<u64>,
    /// Optional token label used to select the PKCS#11 slot.
    #[serde(default)]
    pub token_label: Option<String>,
    /// Private key `CKA_LABEL` inside the token.
    pub key_label: String,
    /// Optional hex-encoded `CKA_ID` disambiguating keys with the same label.
    #[serde(default)]
    pub key_id_hex: Option<String>,
    /// Optional `0600` non-symlink file containing the PKCS#11 user PIN (preferred).
    #[serde(default)]
    pub pin_file: Option<PathBuf>,
    /// Optional environment variable name supplying the PKCS#11 user PIN.
    /// Prefer `pin_file` in production so the PIN does not reside in process env.
    #[serde(default)]
    pub pin_env: Option<String>,
    /// Optional expected ML-DSA SPKI PEM path for startup cross-verification
    /// (also used if the HSM token does not store a separate public-key object).
    #[serde(default)]
    pub spki_pem: Option<PathBuf>,
}

impl fmt::Debug for Pkcs11Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pkcs11Config")
            .field("module_path", &self.module_path)
            .field("slot_id", &self.slot_id)
            .field("token_label", &self.token_label)
            .field("key_label", &self.key_label)
            .field("key_id_hex", &self.key_id_hex)
            .field("pin_file", &self.pin_file)
            .field("pin_env", &self.pin_env)
            .field("spki_pem", &self.spki_pem)
            .finish()
    }
}

/// Extracted PKCS#11 private-key policy attributes validated fail-closed at startup.
#[cfg(any(feature = "pkcs11", test))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct PrivateKeyAttributes {
    pub extractable: Option<bool>,
    pub sensitive: Option<bool>,
    pub sign: Option<bool>,
    pub never_extractable: Option<bool>,
    pub always_sensitive: Option<bool>,
    pub parameter_set: Option<MlDsaLevel>,
}

/// Validates that a PKCS#11 private key object explicitly reports non-extractable,
/// sensitive, signing-capable, and role-matching ML-DSA attributes.
///
/// Fails closed if `C_GetAttributeValue` omitted any required attribute
/// (`CKA_EXTRACTABLE`, `CKA_SENSITIVE`, `CKA_SIGN`, `CKA_PARAMETER_SET`), or if
/// `CKA_NEVER_EXTRACTABLE=false` or `CKA_ALWAYS_SENSITIVE=false`.
#[cfg(any(feature = "pkcs11", test))]
pub(crate) fn validate_private_key_attributes(
    role: SignerRole,
    attrs: &PrivateKeyAttributes,
) -> Result<(), SignerError> {
    if attrs.extractable != Some(false) {
        return Err(SignerError::Backend(
            "PKCS#11 private key must explicitly report CKA_EXTRACTABLE=false",
        ));
    }
    if attrs.sensitive != Some(true) {
        return Err(SignerError::Backend(
            "PKCS#11 private key must explicitly report CKA_SENSITIVE=true",
        ));
    }
    if attrs.sign != Some(true) {
        return Err(SignerError::Backend(
            "PKCS#11 private key must explicitly report CKA_SIGN=true",
        ));
    }
    if attrs.never_extractable == Some(false) {
        return Err(SignerError::Backend(
            "PKCS#11 private key reports CKA_NEVER_EXTRACTABLE=false",
        ));
    }
    if attrs.always_sensitive == Some(false) {
        return Err(SignerError::Backend(
            "PKCS#11 private key reports CKA_ALWAYS_SENSITIVE=false",
        ));
    }
    let Some(actual) = attrs.parameter_set else {
        return Err(SignerError::Backend(
            "PKCS#11 private key missing required CKA_PARAMETER_SET attribute",
        ));
    };
    let expected = role.level();
    if actual != expected {
        return Err(SignerError::Level {
            role,
            expected,
            actual,
        });
    }
    Ok(())
}

/// Safe abstraction over an authenticated PKCS#11 token session bound to one
/// non-exportable ML-DSA private key handle.
pub trait Pkcs11Session: Send + Sync {
    /// The public key corresponding to the token's private key handle.
    fn public_key(&self) -> &MlDsaPublicKey;

    /// Signs `msg` with pure ML-DSA (`CKM_ML_DSA`, empty context, hedged) inside the token.
    ///
    /// # Errors
    ///
    /// Fails closed on any HSM/session error.
    fn sign_pure_ml_dsa(&self, msg: &[u8]) -> Result<Vec<u8>, SignerError>;
}

/// Feature-gated PKCS#11 HSM signer implementing [`Signer`].
///
/// The hardware session cannot export a seed or PKCS#8 key. Startup performs a
/// sign+verify self-test proving the private handle pairs with the advertised
/// public key, and every runtime signature is length-checked and verified
/// against the public key before being returned.
pub struct Pkcs11Signer {
    role: SignerRole,
    session: Box<dyn Pkcs11Session>,
}

impl fmt::Debug for Pkcs11Signer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pkcs11Signer")
            .field("role", &self.role)
            .field("key_id", &self.session.public_key().key_id())
            .finish()
    }
}

impl Pkcs11Signer {
    /// Wraps an already-opened [`Pkcs11Session`] after enforcing that its
    /// ML-DSA parameter set matches `role.level()` and performing a startup
    /// sign+verify self-test proving private/public key pairing.
    ///
    /// # Errors
    ///
    /// Returns [`SignerError::Level`] if the token key's parameter set does not
    /// match `role.level()`, or fails closed if the startup self-test fails.
    pub fn from_session(
        role: SignerRole,
        session: Box<dyn Pkcs11Session>,
    ) -> Result<Self, SignerError> {
        let actual = session.public_key().level();
        let expected = role.level();
        if actual != expected {
            return Err(SignerError::Level {
                role,
                expected,
                actual,
            });
        }
        // Prove at startup that the private key handle actually matches the
        // advertised public key before exposing trust bundles or /readyz.
        let mut challenge = Vec::with_capacity(STARTUP_SELF_TEST_PREFIX.len() + 32);
        challenge.extend_from_slice(STARTUP_SELF_TEST_PREFIX);
        challenge.extend_from_slice(role.to_string().as_bytes());
        let sig = session.sign_pure_ml_dsa(&challenge)?;
        if sig.len() != expected.signature_len() {
            return Err(SignerError::SignatureLength);
        }
        session
            .public_key()
            .verify(&challenge, &sig)
            .map_err(|_| SignerError::Backend("PKCS#11 startup key-pairing self-test failed"))?;
        Ok(Self { role, session })
    }

    /// Opens a PKCS#11 module (sharing one initialized context per module path),
    /// logs into the configured slot/token, enforces non-extractable & sensitive
    /// key attributes, verifies public/private pairing via startup self-test,
    /// and returns a signer handle.
    ///
    /// Requires the `pkcs11` Cargo feature to be enabled.
    ///
    /// # Errors
    ///
    /// Fails closed if the `pkcs11` feature is disabled, the module or slot cannot
    /// be opened, login fails, required security attributes are missing or violated,
    /// the parameter set mismatches `role`, multiple ambiguous keys match, or
    /// the startup self-test fails.
    #[cfg(feature = "pkcs11")]
    pub fn open(role: SignerRole, config: &Pkcs11Config) -> Result<Self, SignerError> {
        let session = cryptoki_driver::CryptokiSession::open(role, config)?;
        Self::from_session(role, Box::new(session))
    }

    /// Fails closed when compiled without the `pkcs11` Cargo feature.
    ///
    /// # Errors
    ///
    /// Always returns [`SignerError::Backend`] explaining that the `pkcs11` feature
    /// must be enabled.
    #[cfg(not(feature = "pkcs11"))]
    pub fn open(_role: SignerRole, _config: &Pkcs11Config) -> Result<Self, SignerError> {
        Err(SignerError::Backend(
            "pkcs11 signer backend requires building arkavo-ca with --features pkcs11",
        ))
    }
}

impl Signer for Pkcs11Signer {
    fn role(&self) -> SignerRole {
        self.role
    }

    fn backend(&self) -> crate::signer::SignerBackend {
        crate::signer::SignerBackend::Pkcs11
    }

    fn public_key(&self) -> &MlDsaPublicKey {
        self.session.public_key()
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, SignerError> {
        let sig = self.session.sign_pure_ml_dsa(msg)?;
        if sig.len() != self.role.level().signature_len() {
            return Err(SignerError::SignatureLength);
        }
        // Fail closed if the HSM returns a corrupted or faulty signature.
        self.session
            .public_key()
            .verify(msg, &sig)
            .map_err(|_| SignerError::Backend("HSM signature failed self-verification"))?;
        Ok(sig)
    }
}

/// Deterministic in-process PKCS#11 token simulator for CI and unit/integration
/// testing without physical HSM hardware.
///
/// Supports injecting session errors, truncated signatures, bit-flipped
/// signatures, and mismatched public keys to verify fail-closed behavior.
pub struct MockPkcs11Session {
    key: MlDsaKey,
    advertised_public: MlDsaPublicKey,
    fail_sign: AtomicBool,
    truncate_sig: AtomicBool,
    corrupt_sig: AtomicBool,
}

impl fmt::Debug for MockPkcs11Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockPkcs11Session")
            .field("key_id", &self.advertised_public.key_id())
            .field("level", &self.advertised_public.level())
            .finish()
    }
}

impl MockPkcs11Session {
    /// Generates a fresh non-exportable mock HSM key for `level`.
    ///
    /// # Errors
    ///
    /// Fails if key generation fails.
    pub fn generate(level: MlDsaLevel) -> Result<Self, SignerError> {
        let key = MlDsaKey::generate(level)?;
        let advertised_public = key.public_key().clone();
        Ok(Self {
            key,
            advertised_public,
            fail_sign: AtomicBool::new(false),
            truncate_sig: AtomicBool::new(false),
            corrupt_sig: AtomicBool::new(false),
        })
    }

    /// Creates a mock HSM session advertising a DIFFERENT public key than its
    /// private signing key (for testing startup key-pairing self-test rejection).
    ///
    /// # Errors
    ///
    /// Fails if key generation fails.
    pub fn generate_with_mismatched_public(level: MlDsaLevel) -> Result<Self, SignerError> {
        let key = MlDsaKey::generate(level)?;
        let other = MlDsaKey::generate(level)?;
        Ok(Self {
            key,
            advertised_public: other.public_key().clone(),
            fail_sign: AtomicBool::new(false),
            truncate_sig: AtomicBool::new(false),
            corrupt_sig: AtomicBool::new(false),
        })
    }

    /// Configures whether `sign_pure_ml_dsa` simulates a PKCS#11 session error.
    pub fn set_fail_sign(&self, fail: bool) {
        self.fail_sign.store(fail, Ordering::SeqCst);
    }

    /// Configures whether `sign_pure_ml_dsa` returns a truncated signature.
    pub fn set_truncate_sig(&self, truncate: bool) {
        self.truncate_sig.store(truncate, Ordering::SeqCst);
    }

    /// Configures whether `sign_pure_ml_dsa` flips a bit in the signature.
    pub fn set_corrupt_sig(&self, corrupt: bool) {
        self.corrupt_sig.store(corrupt, Ordering::SeqCst);
    }
}

impl Pkcs11Session for MockPkcs11Session {
    fn public_key(&self) -> &MlDsaPublicKey {
        &self.advertised_public
    }

    fn sign_pure_ml_dsa(&self, msg: &[u8]) -> Result<Vec<u8>, SignerError> {
        if self.fail_sign.load(Ordering::SeqCst) {
            return Err(SignerError::Backend("mock PKCS#11 CKR_DEVICE_ERROR"));
        }
        let mut sig = self.key.sign(msg)?;
        if self.truncate_sig.load(Ordering::SeqCst) {
            sig.pop();
        }
        if self.corrupt_sig.load(Ordering::SeqCst)
            && let Some(first) = sig.first_mut()
        {
            *first ^= 0xff;
        }
        Ok(sig)
    }
}

#[cfg(feature = "pkcs11")]
mod cryptoki_driver {
    use std::collections::HashMap;
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex, OnceLock};

    use arkavo_ca_api::keys::{pem_decode, read_private_file_string};
    use arkavo_ca_api::{MlDsaLevel, MlDsaPublicKey};
    use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
    use cryptoki::error::{Error as CryptokiError, RvError};
    use cryptoki::mechanism::Mechanism;
    use cryptoki::mechanism::dsa::{HedgeType, SignAdditionalContext};
    use cryptoki::object::{
        Attribute, AttributeType, KeyType, MlDsaParameterSetType, ObjectClass, ObjectHandle,
    };
    use cryptoki::session::{Session, UserType};
    use cryptoki::types::AuthPin;
    use zeroize::Zeroizing;

    use super::{
        Pkcs11Config, Pkcs11Session, PrivateKeyAttributes, validate_private_key_attributes,
    };
    use crate::fs_guard::check_hardened_library;
    use crate::signer::{SignerError, SignerRole};

    /// Shared initialized `Pkcs11` module contexts keyed by canonical module path
    /// so multiple signer roles (e.g., `CaCosigner` + `LogOperator`) can open
    /// sessions against the same HSM module without double `C_Initialize`.
    static SHARED_MODULES: OnceLock<Mutex<HashMap<PathBuf, Arc<Pkcs11>>>> = OnceLock::new();

    pub(super) fn shared_pkcs11_context(module_path: &Path) -> Result<Arc<Pkcs11>, SignerError> {
        if !module_path.is_absolute() {
            return Err(SignerError::Backend(
                "PKCS#11 module_path must be an absolute path",
            ));
        }
        // The module runs inside this process and sees the PIN.
        let canonical = check_hardened_library(module_path).map_err(|err| {
            tracing::error!(path = %module_path.display(), error = %err.message(), "pkcs11.module_rejected");
            SignerError::Backend(err.message())
        })?;
        let registry = SHARED_MODULES.get_or_init(|| Mutex::new(HashMap::new()));
        let mut guard = registry
            .lock()
            .map_err(|_| SignerError::Backend("PKCS#11 registry lock poisoned"))?;
        if let Some(existing) = guard.get(&canonical) {
            return Ok(Arc::clone(existing));
        }
        let ctx = Pkcs11::new(&canonical)
            .map_err(|_| SignerError::Backend("failed to load PKCS#11 module"))?;
        match ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
            Ok(()) => {}
            Err(CryptokiError::Pkcs11(RvError::CryptokiAlreadyInitialized, _)) => {}
            Err(_) => return Err(SignerError::Backend("PKCS#11 C_Initialize failed")),
        }
        let shared = Arc::new(ctx);
        guard.insert(canonical, Arc::clone(&shared));
        Ok(shared)
    }

    pub(super) struct CryptokiSession {
        _ctx: Arc<Pkcs11>,
        session: Mutex<Session>,
        key_handle: ObjectHandle,
        public_key: MlDsaPublicKey,
    }

    impl CryptokiSession {
        pub(super) fn open(role: SignerRole, config: &Pkcs11Config) -> Result<Self, SignerError> {
            if config.key_label.is_empty() {
                return Err(SignerError::Backend("PKCS#11 key_label must not be empty"));
            }
            if config.slot_id.is_none() && config.token_label.is_none() {
                return Err(SignerError::Backend(
                    "PKCS#11 requires either slot_id or token_label",
                ));
            }
            if config.pin_file.is_some() && config.pin_env.is_some() {
                return Err(SignerError::Backend(
                    "PKCS#11 pin_file and pin_env are mutually exclusive",
                ));
            }
            let key_id_bytes = match &config.key_id_hex {
                Some(hex) => Some(decode_hex(hex)?),
                None => None,
            };

            let ctx = shared_pkcs11_context(&config.module_path)?;
            let slots = ctx
                .get_slots_with_token()
                .map_err(|_| SignerError::Backend("PKCS#11 get_slots_with_token failed"))?;
            let slot = select_slot(&ctx, &slots, config.slot_id, config.token_label.as_deref())?;

            let session = ctx
                .open_ro_session(slot)
                .map_err(|_| SignerError::Backend("PKCS#11 open_ro_session failed"))?;

            if let Some(pin) = load_pin(config)? {
                match session.login(UserType::User, Some(&pin)) {
                    Ok(()) => {}
                    // Login state is shared per application per token across sessions.
                    Err(CryptokiError::Pkcs11(RvError::UserAlreadyLoggedIn, _)) => {}
                    Err(_) => return Err(SignerError::Backend("PKCS#11 user login failed")),
                }
            }

            let mut priv_template = vec![
                Attribute::Class(ObjectClass::PRIVATE_KEY),
                Attribute::KeyType(KeyType::ML_DSA),
                Attribute::Label(config.key_label.as_bytes().to_vec()),
            ];
            if let Some(id) = &key_id_bytes {
                priv_template.push(Attribute::Id(id.clone()));
            }
            let priv_handles = session
                .find_objects(&priv_template)
                .map_err(|_| SignerError::Backend("PKCS#11 private key search failed"))?;
            if priv_handles.len() != 1 {
                return Err(SignerError::Backend(
                    "PKCS#11 private key lookup must match exactly one ML-DSA key",
                ));
            }
            let key_handle = priv_handles[0];

            // Enforce ALL required non-exportable, sensitive, signing, and parameter-set
            // attributes fail-closed (explicit presence required).
            let raw_attrs = session
                .get_attributes(
                    key_handle,
                    &[
                        AttributeType::Extractable,
                        AttributeType::Sensitive,
                        AttributeType::Sign,
                        AttributeType::NeverExtractable,
                        AttributeType::AlwaysSensitive,
                        AttributeType::ParameterSet,
                    ],
                )
                .map_err(|_| SignerError::Backend("PKCS#11 get_attributes failed"))?;
            let mut parsed = PrivateKeyAttributes::default();
            for attr in raw_attrs {
                match attr {
                    Attribute::Extractable(v) => parsed.extractable = Some(v),
                    Attribute::Sensitive(v) => parsed.sensitive = Some(v),
                    Attribute::Sign(v) => parsed.sign = Some(v),
                    Attribute::NeverExtractable(v) => parsed.never_extractable = Some(v),
                    Attribute::AlwaysSensitive(v) => parsed.always_sensitive = Some(v),
                    Attribute::ParameterSet(param) => {
                        parsed.parameter_set =
                            Some(param_set_to_level(MlDsaParameterSetType::from(param))?);
                    }
                    _ => {}
                }
            }
            validate_private_key_attributes(role, &parsed)?;

            let expected_spki = match &config.spki_pem {
                Some(path) => Some(load_expected_spki(path, role)?),
                None => None,
            };
            let token_public =
                find_token_public_key(&session, role, &config.key_label, key_id_bytes.as_deref())?;

            let public_key = match (token_public, expected_spki) {
                (Some(from_token), Some(from_pem)) => {
                    if from_token != from_pem {
                        return Err(SignerError::Backend(
                            "PKCS#11 token public key does not match configured spki_pem",
                        ));
                    }
                    from_token
                }
                (Some(from_token), None) => from_token,
                (None, Some(from_pem)) => from_pem,
                (None, None) => {
                    return Err(SignerError::Backend(
                        "PKCS#11 token has no matching public key object and spki_pem is not set",
                    ));
                }
            };

            Ok(Self {
                _ctx: ctx,
                session: Mutex::new(session),
                key_handle,
                public_key,
            })
        }
    }

    impl Pkcs11Session for CryptokiSession {
        fn public_key(&self) -> &MlDsaPublicKey {
            &self.public_key
        }

        fn sign_pure_ml_dsa(&self, msg: &[u8]) -> Result<Vec<u8>, SignerError> {
            let guard = self
                .session
                .lock()
                .map_err(|_| SignerError::Backend("PKCS#11 session lock poisoned"))?;
            // Pure ML-DSA (`CKM_ML_DSA`), empty context, hedged signing.
            let mechanism =
                Mechanism::MlDsa(SignAdditionalContext::new(HedgeType::Preferred, None));
            guard
                .sign(&mechanism, self.key_handle, msg)
                .map_err(|_| SignerError::Backend("PKCS#11 C_Sign failed"))
        }
    }

    pub(super) fn select_slot(
        ctx: &Pkcs11,
        slots: &[cryptoki::slot::Slot],
        slot_id: Option<u64>,
        token_label: Option<&str>,
    ) -> Result<cryptoki::slot::Slot, SignerError> {
        if let Some(target_id) = slot_id {
            for &slot in slots {
                if slot.id() == target_id {
                    if let Some(expected_label) = token_label {
                        let info = ctx
                            .get_token_info(slot)
                            .map_err(|_| SignerError::Backend("PKCS#11 get_token_info failed"))?;
                        if info.label().trim() != expected_label {
                            return Err(SignerError::Backend(
                                "PKCS#11 slot token label does not match",
                            ));
                        }
                    }
                    return Ok(slot);
                }
            }
            return Err(SignerError::Backend("PKCS#11 slot_id not found"));
        }
        let target_label =
            token_label.ok_or(SignerError::Backend("PKCS#11 token_label required"))?;
        let mut matched = None;
        for &slot in slots {
            if let Ok(info) = ctx.get_token_info(slot)
                && info.label().trim() == target_label
            {
                if matched.is_some() {
                    return Err(SignerError::Backend(
                        "multiple PKCS#11 slots matched token_label",
                    ));
                }
                matched = Some(slot);
            }
        }
        matched.ok_or(SignerError::Backend("PKCS#11 token_label not found"))
    }

    fn load_pin(config: &Pkcs11Config) -> Result<Option<AuthPin>, SignerError> {
        if let Some(path) = &config.pin_file {
            // Single-open O_NOFOLLOW + 0600 check + read (TOCTOU-free).
            let raw = read_private_file_string(path)?;
            let trimmed = raw.trim_end_matches(['\r', '\n']);
            if trimmed.is_empty() {
                return Err(SignerError::Backend("PKCS#11 pin_file is empty"));
            }
            return Ok(Some(AuthPin::new(trimmed.to_owned().into_boxed_str())));
        }
        if let Some(var) = &config.pin_env {
            let raw = Zeroizing::new(
                std::env::var(var)
                    .map_err(|_| SignerError::Backend("PKCS#11 pin_env variable not set"))?,
            );
            if raw.is_empty() {
                return Err(SignerError::Backend("PKCS#11 pin_env is empty"));
            }
            return Ok(Some(AuthPin::new(raw.as_str().to_owned().into_boxed_str())));
        }
        Ok(None)
    }

    fn find_token_public_key(
        session: &Session,
        role: SignerRole,
        key_label: &str,
        key_id: Option<&[u8]>,
    ) -> Result<Option<MlDsaPublicKey>, SignerError> {
        let mut pub_template = vec![
            Attribute::Class(ObjectClass::PUBLIC_KEY),
            Attribute::KeyType(KeyType::ML_DSA),
            Attribute::Label(key_label.as_bytes().to_vec()),
        ];
        if let Some(id) = key_id {
            pub_template.push(Attribute::Id(id.to_vec()));
        }
        let handles = session
            .find_objects(&pub_template)
            .map_err(|_| SignerError::Backend("PKCS#11 public key search failed"))?;
        if handles.is_empty() {
            return Ok(None);
        }
        if handles.len() > 1 {
            return Err(SignerError::Backend(
                "PKCS#11 public key lookup matched multiple objects",
            ));
        }
        let attrs = session
            .get_attributes(
                handles[0],
                &[AttributeType::Value, AttributeType::ParameterSet],
            )
            .map_err(|_| SignerError::Backend("PKCS#11 public key get_attributes failed"))?;
        let mut raw_value: Option<Vec<u8>> = None;
        let mut level: Option<MlDsaLevel> = None;
        for attr in attrs {
            match attr {
                Attribute::Value(v) => raw_value = Some(v),
                Attribute::ParameterSet(p) => {
                    level = Some(param_set_to_level(MlDsaParameterSetType::from(p))?);
                }
                _ => {}
            }
        }
        let actual = level.ok_or(SignerError::Backend(
            "PKCS#11 public key object missing CKA_PARAMETER_SET",
        ))?;
        if actual != role.level() {
            return Err(SignerError::Level {
                role,
                expected: role.level(),
                actual,
            });
        }
        let raw = raw_value.ok_or(SignerError::Backend(
            "PKCS#11 public key object missing CKA_VALUE",
        ))?;
        Ok(Some(MlDsaPublicKey::from_raw(actual, &raw)?))
    }

    fn load_expected_spki(path: &Path, role: SignerRole) -> Result<MlDsaPublicKey, SignerError> {
        let text = std::fs::read_to_string(path)
            .map_err(|_| SignerError::Backend("failed to read PKCS#11 spki_pem"))?;
        let der = pem_decode(&text, "PUBLIC KEY")?;
        let key = MlDsaPublicKey::from_spki_der(&der)?;
        if key.level() != role.level() {
            return Err(SignerError::Level {
                role,
                expected: role.level(),
                actual: key.level(),
            });
        }
        Ok(key)
    }

    fn param_set_to_level(param: MlDsaParameterSetType) -> Result<MlDsaLevel, SignerError> {
        if param == MlDsaParameterSetType::ML_DSA_44 {
            Ok(MlDsaLevel::L44)
        } else if param == MlDsaParameterSetType::ML_DSA_65 {
            Ok(MlDsaLevel::L65)
        } else if param == MlDsaParameterSetType::ML_DSA_87 {
            Ok(MlDsaLevel::L87)
        } else {
            Err(SignerError::Backend(
                "unsupported PKCS#11 ML-DSA parameter set",
            ))
        }
    }

    fn decode_hex(hex: &str) -> Result<Vec<u8>, SignerError> {
        if hex.is_empty() || !hex.len().is_multiple_of(2) {
            return Err(SignerError::Backend("invalid PKCS#11 key_id_hex"));
        }
        let mut out = Vec::with_capacity(hex.len() / 2);
        for chunk in hex.as_bytes().as_chunks::<2>().0 {
            let s = std::str::from_utf8(chunk)
                .map_err(|_| SignerError::Backend("invalid PKCS#11 key_id_hex"))?;
            let byte = u8::from_str_radix(s, 16)
                .map_err(|_| SignerError::Backend("invalid PKCS#11 key_id_hex"))?;
            out.push(byte);
        }
        Ok(out)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    fn valid_attrs(level: MlDsaLevel) -> PrivateKeyAttributes {
        PrivateKeyAttributes {
            extractable: Some(false),
            sensitive: Some(true),
            sign: Some(true),
            never_extractable: Some(true),
            always_sensitive: Some(true),
            parameter_set: Some(level),
        }
    }

    #[test]
    fn pkcs11_attribute_validator_fails_closed_on_missing_or_unsafe_attributes() {
        assert!(
            validate_private_key_attributes(SignerRole::CaCosigner, &valid_attrs(MlDsaLevel::L44))
                .is_ok()
        );

        // Missing CKA_EXTRACTABLE fails closed.
        let mut missing_ext = valid_attrs(MlDsaLevel::L44);
        missing_ext.extractable = None;
        assert!(validate_private_key_attributes(SignerRole::CaCosigner, &missing_ext).is_err());

        // CKA_EXTRACTABLE=true fails closed.
        let mut ext_true = valid_attrs(MlDsaLevel::L44);
        ext_true.extractable = Some(true);
        assert!(validate_private_key_attributes(SignerRole::CaCosigner, &ext_true).is_err());

        // Missing or false CKA_SENSITIVE fails closed.
        let mut no_sens = valid_attrs(MlDsaLevel::L44);
        no_sens.sensitive = None;
        assert!(validate_private_key_attributes(SignerRole::CaCosigner, &no_sens).is_err());
        no_sens.sensitive = Some(false);
        assert!(validate_private_key_attributes(SignerRole::CaCosigner, &no_sens).is_err());

        // Missing or false CKA_SIGN fails closed.
        let mut no_sign = valid_attrs(MlDsaLevel::L44);
        no_sign.sign = Some(false);
        assert!(validate_private_key_attributes(SignerRole::CaCosigner, &no_sign).is_err());

        // CKA_NEVER_EXTRACTABLE=false or CKA_ALWAYS_SENSITIVE=false fails closed.
        let mut bad_never = valid_attrs(MlDsaLevel::L44);
        bad_never.never_extractable = Some(false);
        assert!(validate_private_key_attributes(SignerRole::CaCosigner, &bad_never).is_err());
        let mut bad_always = valid_attrs(MlDsaLevel::L44);
        bad_always.always_sensitive = Some(false);
        assert!(validate_private_key_attributes(SignerRole::CaCosigner, &bad_always).is_err());

        // Missing or mismatched CKA_PARAMETER_SET fails closed.
        let mut no_param = valid_attrs(MlDsaLevel::L44);
        no_param.parameter_set = None;
        assert!(validate_private_key_attributes(SignerRole::CaCosigner, &no_param).is_err());
        let wrong_param = valid_attrs(MlDsaLevel::L87);
        assert!(matches!(
            validate_private_key_attributes(SignerRole::CaCosigner, &wrong_param),
            Err(SignerError::Level {
                role: SignerRole::CaCosigner,
                expected: MlDsaLevel::L44,
                actual: MlDsaLevel::L87
            })
        ));
    }

    #[test]
    fn pkcs11_startup_self_test_rejects_mismatched_public_key() {
        let mismatched =
            MockPkcs11Session::generate_with_mismatched_public(MlDsaLevel::L44).expect("mock");
        let err = Pkcs11Signer::from_session(SignerRole::CaCosigner, Box::new(mismatched))
            .expect_err("mismatched pubkey must fail startup self-test");
        assert!(matches!(err, SignerError::Backend(_)));
    }

    #[cfg(feature = "pkcs11")]
    #[test]
    fn pkcs11_rejects_relative_module_path() {
        let cfg = Pkcs11Config {
            module_path: PathBuf::from("relative/libpkcs11.so"),
            slot_id: None,
            token_label: Some("tok".to_owned()),
            key_label: "ca-cosigner".to_owned(),
            key_id_hex: None,
            pin_file: None,
            pin_env: None,
            spki_pem: None,
        };
        let err = Pkcs11Signer::open(SignerRole::CaCosigner, &cfg).expect_err("relative path");
        assert!(matches!(err, SignerError::Backend(_)));
    }

    #[cfg(all(unix, feature = "pkcs11"))]
    #[test]
    fn pkcs11_refuses_a_module_that_others_can_change() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let module = dir.path().join("libhsm.so");
        std::fs::write(&module, b"not a library").expect("write");
        std::fs::set_permissions(&module, std::fs::Permissions::from_mode(0o666)).expect("chmod");
        let err = cryptoki_driver::shared_pkcs11_context(&module).expect_err("writable module");
        // Refused by the permission check, before anything tries to load it.
        assert!(
            matches!(err, SignerError::Backend(reason) if reason.contains("must not be")),
            "unexpected error: {err}"
        );
    }

    #[cfg(feature = "pkcs11")]
    #[test]
    fn pkcs11_cryptoki_session_shares_module_and_login_against_softhsm2() {
        let Ok(lib_path) = std::env::var("ARKAVO_TEST_SOFTHSM2_LIB") else {
            return;
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let bad_pin = dir.path().join("bad.pin");
        let good_pin = dir.path().join("good.pin");
        arkavo_ca_api::keys::write_private_file(&bad_pin, b"000000\n").expect("write bad pin");
        arkavo_ca_api::keys::write_private_file(&good_pin, b"123456\n").expect("write good pin");

        // 1. Bad PIN fails login before any session logs in.
        let bad_cfg = Pkcs11Config {
            module_path: PathBuf::from(&lib_path),
            slot_id: None,
            token_label: Some("arkavo-ci-token".to_owned()),
            key_label: "missing-ca-key".to_owned(),
            key_id_hex: None,
            pin_file: Some(bad_pin),
            pin_env: None,
            spki_pem: None,
        };
        let err = Pkcs11Signer::open(SignerRole::CaCosigner, &bad_cfg).expect_err("bad pin");
        assert!(
            matches!(err, SignerError::Backend("PKCS#11 user login failed")),
            "unexpected error for bad pin: {err}"
        );

        // 2. Hold an active logged-in session open (simulating a live CaCosigner session)
        // while opening LogOperator against the SAME module and token: exercises both
        // shared module context caching AND RvError::UserAlreadyLoggedIn tolerance.
        let ctx = cryptoki_driver::shared_pkcs11_context(std::path::Path::new(&lib_path))
            .expect("shared ctx");
        let slots = ctx.get_slots_with_token().expect("slots");
        let slot = cryptoki_driver::select_slot(&ctx, &slots, None, Some("arkavo-ci-token"))
            .expect("select slot");
        let held_session = ctx.open_ro_session(slot).expect("open held session");
        held_session
            .login(
                cryptoki::session::UserType::User,
                Some(&cryptoki::types::AuthPin::new(
                    "123456".to_owned().into_boxed_str(),
                )),
            )
            .expect("initial login");

        for (role, label) in [
            (SignerRole::CaCosigner, "missing-ca-key"),
            (SignerRole::LogOperator, "missing-op-key"),
        ] {
            let cfg = Pkcs11Config {
                module_path: PathBuf::from(&lib_path),
                slot_id: None,
                token_label: Some("arkavo-ci-token".to_owned()),
                key_label: label.to_owned(),
                key_id_hex: None,
                pin_file: Some(good_pin.clone()),
                pin_env: None,
                spki_pem: None,
            };
            let err = Pkcs11Signer::open(role, &cfg).expect_err("missing key");
            assert!(
                matches!(
                    err,
                    SignerError::Backend(
                        "PKCS#11 private key lookup must match exactly one ML-DSA key"
                    )
                ),
                "expected key lookup error after shared init + UserAlreadyLoggedIn for {role}, got: {err}"
            );
        }
        drop(held_session);
    }
}
