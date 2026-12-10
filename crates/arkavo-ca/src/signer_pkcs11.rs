//! PKCS#11 HSM ML-DSA signer backend (`pkcs11`).
//!
//! Enforces pure ML-DSA (`CKM_ML_DSA`) with an empty context, verifies exact
//! [`MlDsaLevel::signature_len`] and signature validity against the token's
//! public key on every sign call, checks non-extractability when opening via
//! `cryptoki`, and never exports private key material.

use std::fmt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};

use arkavo_ca_api::{MlDsaKey, MlDsaLevel, MlDsaPublicKey};
use serde::{Deserialize, Serialize};

use crate::signer::{Signer, SignerError, SignerRole};

/// Configuration for opening a PKCS#11 ML-DSA signing key.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Pkcs11Config {
    /// Path to the PKCS#11 provider shared library (e.g., `/usr/lib/softhsm/libsofthsm2.so`).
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
    /// Optional `0600` non-symlink file containing the PKCS#11 user PIN.
    #[serde(default)]
    pub pin_file: Option<PathBuf>,
    /// Optional environment variable name supplying the PKCS#11 user PIN.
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
/// The hardware session cannot export a seed or PKCS#8 key. Every signature
/// returned by the token is length-checked and verified against the token's
/// public key before being handed to the caller.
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
    /// ML-DSA parameter set matches `role.level()`.
    ///
    /// # Errors
    ///
    /// Returns [`SignerError::Level`] if the token key's parameter set does not
    /// match `role.level()`.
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
        Ok(Self { role, session })
    }

    /// Opens a PKCS#11 module, logs into the configured slot/token, locates the
    /// non-exportable ML-DSA key matching `role.level()`, and returns a signer handle.
    ///
    /// Requires the `pkcs11` Cargo feature to be enabled.
    ///
    /// # Errors
    ///
    /// Fails closed if the `pkcs11` feature is disabled, the module or slot cannot
    /// be opened, login fails, the key is extractable or has the wrong ML-DSA
    /// parameter set, or multiple ambiguous keys match.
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
/// Supports injecting session errors, truncated signatures, and bit-flipped
/// signatures to verify fail-closed behavior.
pub struct MockPkcs11Session {
    key: MlDsaKey,
    fail_sign: AtomicBool,
    truncate_sig: AtomicBool,
    corrupt_sig: AtomicBool,
}

impl fmt::Debug for MockPkcs11Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MockPkcs11Session")
            .field("key_id", &self.key.public_key().key_id())
            .field("level", &self.key.level())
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
        Ok(Self {
            key: MlDsaKey::generate(level)?,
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
        self.key.public_key()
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
    use std::path::Path;
    use std::sync::Mutex;

    use arkavo_ca_api::keys::{check_private_permissions, pem_decode};
    use arkavo_ca_api::{MlDsaLevel, MlDsaPublicKey};
    use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
    use cryptoki::mechanism::Mechanism;
    use cryptoki::mechanism::dsa::{HedgeType, SignAdditionalContext};
    use cryptoki::object::{
        Attribute, AttributeType, KeyType, MlDsaParameterSetType, ObjectClass, ObjectHandle,
    };
    use cryptoki::session::{Session, UserType};
    use cryptoki::types::AuthPin;
    use zeroize::Zeroizing;

    use super::{Pkcs11Config, Pkcs11Session};
    use crate::signer::{SignerError, SignerRole};

    pub(super) struct CryptokiSession {
        _ctx: Pkcs11,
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

            let ctx = Pkcs11::new(&config.module_path)
                .map_err(|_| SignerError::Backend("failed to load PKCS#11 module"))?;
            ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
                .map_err(|_| SignerError::Backend("PKCS#11 C_Initialize failed"))?;

            let slots = ctx
                .get_slots_with_token()
                .map_err(|_| SignerError::Backend("PKCS#11 get_slots_with_token failed"))?;
            let slot = select_slot(&ctx, &slots, config.slot_id, config.token_label.as_deref())?;

            let session = ctx
                .open_ro_session(slot)
                .map_err(|_| SignerError::Backend("PKCS#11 open_ro_session failed"))?;

            if let Some(pin) = load_pin(config)? {
                session
                    .login(UserType::User, Some(&pin))
                    .map_err(|_| SignerError::Backend("PKCS#11 user login failed"))?;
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

            // Enforce non-extractable private key and exact role parameter set.
            let attrs = session
                .get_attributes(
                    key_handle,
                    &[
                        AttributeType::Extractable,
                        AttributeType::ParameterSet,
                    ],
                )
                .map_err(|_| SignerError::Backend("PKCS#11 get_attributes failed"))?;
            for attr in attrs {
                match attr {
                    Attribute::Extractable(true) => {
                        return Err(SignerError::Backend(
                            "PKCS#11 private key must be non-extractable (CKA_EXTRACTABLE=false)",
                        ));
                    }
                    Attribute::ParameterSet(param) => {
                        let actual = param_set_to_level(MlDsaParameterSetType::from(param))?;
                        let expected = role.level();
                        if actual != expected {
                            return Err(SignerError::Level {
                                role,
                                expected,
                                actual,
                            });
                        }
                    }
                    _ => {}
                }
            }

            let expected_spki = match &config.spki_pem {
                Some(path) => Some(load_expected_spki(path, role)?),
                None => None,
            };
            let token_public = find_token_public_key(
                &session,
                role,
                &config.key_label,
                key_id_bytes.as_deref(),
            )?;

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
            let mechanism = Mechanism::MlDsa(SignAdditionalContext::new(HedgeType::Preferred, None));
            guard
                .sign(&mechanism, self.key_handle, msg)
                .map_err(|_| SignerError::Backend("PKCS#11 C_Sign failed"))
        }
    }

    fn select_slot(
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
            check_private_permissions(path)?;
            let raw = Zeroizing::new(
                std::fs::read_to_string(path)
                    .map_err(|_| SignerError::Backend("failed to read PKCS#11 pin_file"))?,
            );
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
        let mut level = role.level();
        for attr in attrs {
            match attr {
                Attribute::Value(v) => raw_value = Some(v),
                Attribute::ParameterSet(p) => {
                    level = param_set_to_level(MlDsaParameterSetType::from(p))?;
                }
                _ => {}
            }
        }
        if level != role.level() {
            return Err(SignerError::Level {
                role,
                expected: role.level(),
                actual: level,
            });
        }
        let raw = raw_value.ok_or(SignerError::Backend(
            "PKCS#11 public key object missing CKA_VALUE",
        ))?;
        Ok(Some(MlDsaPublicKey::from_raw(level, &raw)?))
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
            Err(SignerError::Backend("unsupported PKCS#11 ML-DSA parameter set"))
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
