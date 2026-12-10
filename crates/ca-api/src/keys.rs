//! ML-DSA keys (FIPS 204, pure ML-DSA, empty context) backed by aws-lc-rs.
//!
//! Private keys are PKCS#8 (RFC 5208) in the RFC 9881 seed form, stored as
//! PEM `PRIVATE KEY`. Public keys travel as DER SubjectPublicKeyInfo whose
//! AlgorithmIdentifier is byte-for-byte the RFC 9881 encoding (parameters
//! absent), as CQRP 2.4.3 requires.

use aws_lc_rs::digest;
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::signature::{
    self, KeyPair, PqdsaKeyPair, PqdsaSigningAlgorithm, PqdsaVerificationAlgorithm,
    UnparsedPublicKey,
};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use std::fmt;
use std::io::Read as _;
use std::path::Path;
use zeroize::Zeroizing;

/// Errors from key handling.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    /// Reading or writing a key file failed.
    #[error("key file {path}: {source}")]
    Io {
        /// The file.
        path: String,
        /// The cause.
        source: std::io::Error,
    },
    /// The key file is readable by group or others.
    #[error("key file {0} must not be readable by group or others (chmod 600)")]
    Permissions(String),
    /// The encoding is not valid for the expected algorithm.
    #[error("invalid key encoding: {0}")]
    Encoding(&'static str),
    /// The cryptographic module failed.
    #[error("cryptographic operation failed")]
    Crypto,
}

/// ML-DSA parameter set.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MlDsaLevel {
    /// ML-DSA-44 (NIST category 2). OID 2.16.840.1.101.3.4.3.17.
    L44,
    /// ML-DSA-65 (NIST category 3). OID 2.16.840.1.101.3.4.3.18.
    L65,
    /// ML-DSA-87 (NIST category 5). OID 2.16.840.1.101.3.4.3.19.
    L87,
}

impl MlDsaLevel {
    /// All levels, smallest first.
    pub const ALL: [Self; 3] = [Self::L44, Self::L65, Self::L87];

    /// Last OID arc (17, 18 or 19).
    #[must_use]
    pub fn oid_arc(self) -> u8 {
        match self {
            Self::L44 => 0x11,
            Self::L65 => 0x12,
            Self::L87 => 0x13,
        }
    }

    /// Dotted OID.
    #[must_use]
    pub fn oid(self) -> &'static str {
        match self {
            Self::L44 => "2.16.840.1.101.3.4.3.17",
            Self::L65 => "2.16.840.1.101.3.4.3.18",
            Self::L87 => "2.16.840.1.101.3.4.3.19",
        }
    }

    /// Name as used by JOSE/COSE (RFC 9964) and in trust bundles.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::L44 => "ML-DSA-44",
            Self::L65 => "ML-DSA-65",
            Self::L87 => "ML-DSA-87",
        }
    }

    /// Parses [`Self::name`].
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|l| l.name() == name)
    }

    /// COSE algorithm identifier (RFC 9964).
    #[must_use]
    pub fn cose_alg(self) -> i64 {
        match self {
            Self::L44 => -48,
            Self::L65 => -49,
            Self::L87 => -50,
        }
    }

    /// Raw public key length in bytes.
    #[must_use]
    pub fn public_key_len(self) -> usize {
        match self {
            Self::L44 => 1312,
            Self::L65 => 1952,
            Self::L87 => 2592,
        }
    }

    /// Signature length in bytes.
    #[must_use]
    pub fn signature_len(self) -> usize {
        match self {
            Self::L44 => 2420,
            Self::L65 => 3309,
            Self::L87 => 4627,
        }
    }

    /// DER AlgorithmIdentifier, parameters absent (RFC 9881 / CQRP 2.4.3).
    #[must_use]
    pub fn algorithm_identifier_der(self) -> [u8; 13] {
        [
            0x30,
            0x0b,
            0x06,
            0x09,
            0x60,
            0x86,
            0x48,
            0x01,
            0x65,
            0x03,
            0x04,
            0x03,
            self.oid_arc(),
        ]
    }

    fn signing(self) -> &'static PqdsaSigningAlgorithm {
        match self {
            Self::L44 => &signature::ML_DSA_44_SIGNING,
            Self::L65 => &signature::ML_DSA_65_SIGNING,
            Self::L87 => &signature::ML_DSA_87_SIGNING,
        }
    }

    fn verification(self) -> &'static PqdsaVerificationAlgorithm {
        match self {
            Self::L44 => &signature::ML_DSA_44,
            Self::L65 => &signature::ML_DSA_65,
            Self::L87 => &signature::ML_DSA_87,
        }
    }
}

impl fmt::Display for MlDsaLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// An ML-DSA public key.
#[derive(Clone, PartialEq, Eq)]
pub struct MlDsaPublicKey {
    level: MlDsaLevel,
    raw: Vec<u8>,
}

impl fmt::Debug for MlDsaPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaPublicKey")
            .field("level", &self.level)
            .field("key_id", &self.key_id())
            .finish()
    }
}

impl MlDsaPublicKey {
    /// Wraps a raw (FIPS 204 encoded) public key.
    ///
    /// # Errors
    /// Fails if the length doesn't match the level.
    pub fn from_raw(level: MlDsaLevel, raw: &[u8]) -> Result<Self, KeyError> {
        if raw.len() != level.public_key_len() {
            return Err(KeyError::Encoding("ML-DSA public key length"));
        }
        Ok(Self {
            level,
            raw: raw.to_vec(),
        })
    }

    /// Parses a DER SubjectPublicKeyInfo, requiring the exact RFC 9881 encoding.
    ///
    /// # Errors
    /// Fails for any other algorithm, non-canonical encoding or trailing data.
    pub fn from_spki_der(der: &[u8]) -> Result<Self, KeyError> {
        for level in MlDsaLevel::ALL {
            let n = level.public_key_len();
            if der.len() == spki_len(level) && der.len() > n {
                let (prefix, raw) = der.split_at(der.len() - n);
                if prefix == spki_prefix(level).as_slice() {
                    return Self::from_raw(level, raw);
                }
            }
        }
        Err(KeyError::Encoding(
            "not an RFC 9881 ML-DSA SubjectPublicKeyInfo",
        ))
    }

    /// The parameter set.
    #[must_use]
    pub fn level(&self) -> MlDsaLevel {
        self.level
    }

    /// The raw public key.
    #[must_use]
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// DER SubjectPublicKeyInfo.
    #[must_use]
    pub fn spki_der(&self) -> Vec<u8> {
        let mut out = spki_prefix(self.level);
        out.extend_from_slice(&self.raw);
        out
    }

    /// Key ID: lower-case hex of the first 16 bytes of SHA-256(SPKI DER).
    #[must_use]
    pub fn key_id(&self) -> String {
        let d = digest::digest(&digest::SHA256, &self.spki_der());
        hex_lower(&d.as_ref()[..16])
    }

    /// Verifies a pure ML-DSA signature with an empty context.
    ///
    /// # Errors
    /// Fails if the signature is invalid.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), KeyError> {
        if sig.len() != self.level.signature_len() {
            return Err(KeyError::Crypto);
        }
        UnparsedPublicKey::new(self.level.verification(), &self.raw)
            .verify(msg, sig)
            .map_err(|_| KeyError::Crypto)
    }
}

/// An ML-DSA key pair.
pub struct MlDsaKey {
    level: MlDsaLevel,
    pair: PqdsaKeyPair,
    public: MlDsaPublicKey,
}

impl fmt::Debug for MlDsaKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MlDsaKey")
            .field("public", &self.public)
            .finish_non_exhaustive()
    }
}

impl MlDsaKey {
    /// Generates a fresh key pair.
    ///
    /// # Errors
    /// Fails if the module fails.
    pub fn generate(level: MlDsaLevel) -> Result<Self, KeyError> {
        let pair = PqdsaKeyPair::generate(level.signing()).map_err(|_| KeyError::Crypto)?;
        Self::wrap(level, pair)
    }

    /// Parses PKCS#8 DER for the given level.
    ///
    /// # Errors
    /// Fails if the key isn't a valid key of that level.
    pub fn from_pkcs8_der(level: MlDsaLevel, der: &[u8]) -> Result<Self, KeyError> {
        let pair = PqdsaKeyPair::from_pkcs8(level.signing(), der)
            .map_err(|_| KeyError::Encoding("PKCS#8 ML-DSA private key"))?;
        Self::wrap(level, pair)
    }

    /// Parses PKCS#8 DER, detecting the level.
    ///
    /// # Errors
    /// Fails if the key isn't an ML-DSA key.
    pub fn from_pkcs8_der_any(der: &[u8]) -> Result<Self, KeyError> {
        MlDsaLevel::ALL
            .into_iter()
            .find_map(|l| Self::from_pkcs8_der(l, der).ok())
            .ok_or(KeyError::Encoding("PKCS#8 ML-DSA private key"))
    }

    /// Parses a PEM `PRIVATE KEY` string, detecting the ML-DSA parameter set.
    ///
    /// # Errors
    /// Fails if the PEM is invalid or not an ML-DSA PKCS#8 private key.
    pub fn from_pkcs8_pem(pem: &str) -> Result<Self, KeyError> {
        let der = pem_decode_private(pem, "PRIVATE KEY")?;
        Self::from_pkcs8_der_any(&der)
    }

    /// Loads a PEM `PRIVATE KEY` file, refusing symlinks or files readable by
    /// group or others (fail closed).
    ///
    /// # Errors
    /// Fails on I/O, permission or encoding errors.
    pub fn load_pem_file(path: &Path) -> Result<Self, KeyError> {
        let text = read_private_file(path)?;
        Self::from_pkcs8_pem(&text)
    }

    /// Writes this key as a PEM `PRIVATE KEY` file with mode 0600, refusing to
    /// overwrite an existing file.
    ///
    /// # Errors
    /// Fails on I/O errors or if the file exists.
    pub fn write_pem_file(&self, path: &Path) -> Result<(), KeyError> {
        let pem = self.to_pkcs8_pem()?;
        write_private_file(path, pem.as_bytes())
    }

    /// PKCS#8 DER (seed form), zeroized on drop.
    ///
    /// # Errors
    /// Fails if the module can't serialize the key.
    pub fn to_pkcs8_der(&self) -> Result<Zeroizing<Vec<u8>>, KeyError> {
        self.pair
            .to_pkcs8v1()
            .map(|d| Zeroizing::new(d.as_ref().to_vec()))
            .map_err(|_| KeyError::Crypto)
    }

    /// PKCS#8 PEM, zeroized on drop.
    ///
    /// # Errors
    /// Fails if the module can't serialize the key.
    pub fn to_pkcs8_pem(&self) -> Result<Zeroizing<String>, KeyError> {
        let der = self.to_pkcs8_der()?;
        Ok(pem_encode_private("PRIVATE KEY", &der))
    }

    /// The parameter set.
    #[must_use]
    pub fn level(&self) -> MlDsaLevel {
        self.level
    }

    /// The public key.
    #[must_use]
    pub fn public_key(&self) -> &MlDsaPublicKey {
        &self.public
    }

    /// Signs with pure ML-DSA and an empty context (hedged).
    ///
    /// # Errors
    /// Fails if the module fails.
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, KeyError> {
        let mut sig = vec![0u8; self.level.signature_len()];
        let n = self
            .pair
            .sign(msg, &mut sig)
            .map_err(|_| KeyError::Crypto)?;
        if n != sig.len() {
            return Err(KeyError::Crypto);
        }
        Ok(sig)
    }

    fn wrap(level: MlDsaLevel, pair: PqdsaKeyPair) -> Result<Self, KeyError> {
        let der = pair.public_key().as_der().map_err(|_| KeyError::Crypto)?;
        let public = MlDsaPublicKey::from_spki_der(der.as_ref())?;
        if public.level != level {
            return Err(KeyError::Encoding("ML-DSA level mismatch"));
        }
        Ok(Self {
            level,
            pair,
            public,
        })
    }
}

fn spki_len(level: MlDsaLevel) -> usize {
    4 + 13 + 4 + 1 + level.public_key_len()
}

fn spki_prefix(level: MlDsaLevel) -> Vec<u8> {
    let n = level.public_key_len();
    let bit_len = n + 1;
    let inner = 13 + 4 + bit_len;
    let mut out = Vec::with_capacity(4 + inner);
    out.extend_from_slice(&[0x30, 0x82]);
    out.extend_from_slice(&u16::try_from(inner).unwrap_or(u16::MAX).to_be_bytes());
    out.extend_from_slice(&level.algorithm_identifier_der());
    out.extend_from_slice(&[0x03, 0x82]);
    out.extend_from_slice(&u16::try_from(bit_len).unwrap_or(u16::MAX).to_be_bytes());
    out.push(0x00);
    out
}

/// Encodes PEM with 64-column lines.
#[must_use]
pub fn pem_encode(label: &str, der: &[u8]) -> String {
    let b64 = STANDARD.encode(der);
    let mut out = format!("-----BEGIN {label}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

/// Decodes the first PEM block with the given label.
///
/// # Errors
/// Fails if no such block exists or the base64 is invalid.
pub fn pem_decode(text: &str, label: &str) -> Result<Vec<u8>, KeyError> {
    pem_decode_all(text, label)?
        .into_iter()
        .next()
        .ok_or(KeyError::Encoding("missing PEM block"))
}

/// Decodes every PEM block with the given label, in order.
///
/// # Errors
/// Fails if a block is unterminated or its base64 is invalid.
pub fn pem_decode_all(text: &str, label: &str) -> Result<Vec<Vec<u8>>, KeyError> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(&begin) {
        let after = &rest[start + begin.len()..];
        let stop = after
            .find(&end)
            .ok_or(KeyError::Encoding("unterminated PEM block"))?;
        let body: String = after[..stop]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        out.push(
            STANDARD
                .decode(body)
                .map_err(|_| KeyError::Encoding("PEM base64"))?,
        );
        rest = &after[stop + end.len()..];
    }
    Ok(out)
}

fn pem_encode_private(label: &str, der: &[u8]) -> Zeroizing<String> {
    let b64 = Zeroizing::new(STANDARD.encode(der));
    let mut out = Zeroizing::new(format!("-----BEGIN {label}-----\n"));
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(&format!("-----END {label}-----\n"));
    out
}

pub(crate) fn pem_decode_private(text: &str, label: &str) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let start = text
        .find(&begin)
        .ok_or(KeyError::Encoding("missing PEM block"))?;
    let after = &text[start + begin.len()..];
    let stop = after
        .find(&end)
        .ok_or(KeyError::Encoding("unterminated PEM block"))?;
    let body: Zeroizing<String> = Zeroizing::new(
        after[..stop]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect(),
    );
    STANDARD
        .decode(body.as_str())
        .map(Zeroizing::new)
        .map_err(|_| KeyError::Encoding("PEM base64"))
}

/// Maximum size in bytes accepted when reading a private key file.
const MAX_PRIVATE_KEY_FILE_BYTES: u64 = 64 * 1024;

/// Opens a private key file atomically with `O_NOFOLLOW`, verifies it is a
/// regular file with exact mode `0600` on the open descriptor, and enforces
/// [`MAX_PRIVATE_KEY_FILE_BYTES`].
fn open_private_file(path: &Path) -> Result<std::fs::File, KeyError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut opts = std::fs::OpenOptions::new();
        opts.read(true).custom_flags(libc::O_NOFOLLOW);
        let file = opts.open(path).map_err(|source| {
            if source.raw_os_error() == Some(libc::ELOOP) {
                KeyError::Permissions(path.display().to_string())
            } else {
                KeyError::Io {
                    path: path.display().to_string(),
                    source,
                }
            }
        })?;
        let meta = file.metadata().map_err(|source| KeyError::Io {
            path: path.display().to_string(),
            source,
        })?;
        if !meta.is_file() || meta.permissions().mode() & 0o7777 != 0o600 {
            return Err(KeyError::Permissions(path.display().to_string()));
        }
        if meta.len() > MAX_PRIVATE_KEY_FILE_BYTES {
            return Err(KeyError::Encoding("private key file too large"));
        }
        Ok(file)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(KeyError::Permissions(path.display().to_string()))
    }
}

/// Opens a private file once with `O_NOFOLLOW`, verifies it is a regular file
/// with exact mode `0600` on the open descriptor, and reads up to
/// [`MAX_PRIVATE_KEY_FILE_BYTES`] into a zeroizing byte buffer (TOCTOU-free).
///
/// # Errors
/// Fails on I/O errors, symlinks, non-`0600` permissions, or oversized files.
pub fn read_private_file_bytes(path: &Path) -> Result<Zeroizing<Vec<u8>>, KeyError> {
    let io = |source| KeyError::Io {
        path: path.display().to_string(),
        source,
    };
    let file = open_private_file(path)?;
    let mut raw = Zeroizing::new(Vec::new());
    file.take(MAX_PRIVATE_KEY_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(io)?;
    if raw.len() as u64 > MAX_PRIVATE_KEY_FILE_BYTES {
        return Err(KeyError::Encoding("private key file too large"));
    }
    Ok(raw)
}

/// Opens a private file once with `O_NOFOLLOW`, verifies it is a regular file
/// with exact mode `0600` on the open descriptor, and reads UTF-8 text into a
/// zeroizing string buffer (TOCTOU-free).
///
/// # Errors
/// Fails on I/O errors, symlinks, non-`0600` permissions, oversized files, or non-UTF-8 content.
pub fn read_private_file_string(path: &Path) -> Result<Zeroizing<String>, KeyError> {
    let mut raw = read_private_file_bytes(path)?;
    let text = String::from_utf8(std::mem::take(&mut *raw))
        .map_err(|_| KeyError::Encoding("private key UTF-8"))?;
    Ok(Zeroizing::new(text))
}

/// Internal crate alias for [`read_private_file_string`].
pub(crate) fn read_private_file(path: &Path) -> Result<Zeroizing<String>, KeyError> {
    read_private_file_string(path)
}

/// Refuses symlinks and private files whose mode is not `0600`.
///
/// # Errors
/// Fails if the file can't be inspected, is a symlink, or does not have mode `0600`.
pub fn check_private_permissions(path: &Path) -> Result<(), KeyError> {
    let _ = open_private_file(path)?;
    Ok(())
}

/// Creates a new file with mode 0600 (fails if it exists).
///
/// # Errors
/// Fails on I/O errors or if the file exists.
pub fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), KeyError> {
    use std::io::Write as _;
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let io = |source| KeyError::Io {
        path: path.display().to_string(),
        source,
    };
    let mut f = opts.open(path).map_err(io)?;
    f.write_all(bytes).map_err(io)?;
    f.sync_all().map_err(io)
}

/// Lower-case hex.
#[must_use]
pub fn hex_lower(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_and_spki_round_trip() -> Result<(), KeyError> {
        for level in MlDsaLevel::ALL {
            let key = MlDsaKey::generate(level)?;
            let sig = key.sign(b"msg")?;
            key.public_key().verify(b"msg", &sig)?;
            assert!(key.public_key().verify(b"other", &sig).is_err());
            let spki = key.public_key().spki_der();
            assert_eq!(&spki[4..17], level.algorithm_identifier_der().as_slice());
            let parsed = MlDsaPublicKey::from_spki_der(&spki)?;
            assert_eq!(&parsed, key.public_key());
            let again = MlDsaKey::from_pkcs8_der_any(&key.to_pkcs8_der()?)?;
            assert_eq!(again.public_key(), key.public_key());
        }
        Ok(())
    }

    #[test]
    fn rejects_trailing_spki_data() -> Result<(), KeyError> {
        let key = MlDsaKey::generate(MlDsaLevel::L44)?;
        let mut spki = key.public_key().spki_der();
        spki.push(0);
        assert!(MlDsaPublicKey::from_spki_der(&spki).is_err());
        Ok(())
    }

    #[test]
    fn key_file_permissions_enforced() -> Result<(), Box<dyn std::error::Error>> {
        let dir = std::env::temp_dir().join(format!("ca-api-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir)?;
        let path = dir.join("k.pem");
        let _ = std::fs::remove_file(&path);
        let key = MlDsaKey::generate(MlDsaLevel::L87)?;
        key.write_pem_file(&path)?;
        assert_eq!(
            MlDsaKey::load_pem_file(&path)?.public_key(),
            key.public_key()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for bad_mode in [0o644, 0o400, 0o700] {
                std::fs::set_permissions(&path, std::fs::Permissions::from_mode(bad_mode))?;
                assert!(
                    matches!(
                        MlDsaKey::load_pem_file(&path),
                        Err(KeyError::Permissions(_))
                    ),
                    "mode {bad_mode:04o} should be refused"
                );
            }
            // Symlinks must be rejected atomically via O_NOFOLLOW.
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
            let link = dir.join("k.link.pem");
            let _ = std::fs::remove_file(&link);
            std::os::unix::fs::symlink(&path, &link)?;
            assert!(matches!(
                MlDsaKey::load_pem_file(&link),
                Err(KeyError::Permissions(_))
            ));
            assert!(matches!(
                check_private_permissions(&link),
                Err(KeyError::Permissions(_))
            ));

            // Oversized private key files must be refused before unbounded reads.
            let huge = dir.join("huge.pem");
            let _ = std::fs::remove_file(&huge);
            let big = vec![b'A'; usize::try_from(MAX_PRIVATE_KEY_FILE_BYTES + 1)?];
            write_private_file(&huge, &big)?;
            assert!(matches!(
                MlDsaKey::load_pem_file(&huge),
                Err(KeyError::Encoding(_))
            ));
        }
        std::fs::remove_dir_all(&dir)?;
        Ok(())
    }
}
