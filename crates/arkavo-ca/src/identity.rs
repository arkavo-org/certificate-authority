//! Configurable CA and mirror cryptographic identity (Trust Anchor IDs,
//! log origin, cosigner names, COSE audience, and issuance log number).
//!
//! All runtime identifiers derive from a validated [`CaIdentity`] so no
//! hardcoded documentation PEN (`32473`) leaks into production deployments.

use arkavo_ca_api::landmarks_aad;
use mtc::{MAX_SERIAL, MIN_SERIAL, TrustAnchorId, pack_serial};
use signed_note::KeyName;

/// IANA Private Enterprise Number reserved for documentation (RFC 5612).
pub const DOCUMENTATION_PEN: &str = "32473";

/// Development/test default CA Trust Anchor ID (documentation PEN).
pub const DEFAULT_CA_TRUST_ANCHOR_ID: &str = "32473.1001";

/// Development/test default mirror Trust Anchor ID (documentation PEN).
pub const DEFAULT_MIRROR_TRUST_ANCHOR_ID: &str = "32473.1002";

/// Default issuance log number.
pub const DEFAULT_LOG_NUMBER: u16 = 1;

/// Minimum issuance log number within the CA certificate `minSerial..=maxSerial` range.
pub const MIN_LOG_NUMBER: u16 = 1;

/// Maximum issuance log number within the CA certificate `minSerial..=maxSerial` range.
pub const MAX_LOG_NUMBER: u16 = 5;

/// Why a [`CaIdentity`] configuration was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdentityError {
    /// CA or mirror Trust Anchor ID is not a valid `RELATIVE-OID` (`1..=32` binary bytes per TAI-08 §4).
    #[error("invalid {role} trust anchor id: must be a valid RELATIVE-OID (<= 32 bytes binary)")]
    InvalidTrustAnchorId {
        /// Which identity failed (`"ca"` or `"mirror"`).
        role: &'static str,
    },
    /// CA and mirror Trust Anchor IDs must be distinct.
    #[error("CA and mirror trust anchor IDs must be distinct")]
    DuplicateTrustAnchorId,
    /// CA and mirror Trust Anchor IDs must not be OID prefixes of each other.
    #[error("CA and mirror trust anchor IDs must not overlap as OID prefixes")]
    OverlappingTrustAnchorId,
    /// Issuance log number is outside `[1, 5]` / CA certificate serial range.
    #[error("log number {0} must be within 1..=5")]
    InvalidLogNumber(u16),
    /// Derived signed-note cosigner name or log origin is not valid for signed-note / COSE AAD.
    #[error("derived signed-note name or log origin is invalid")]
    InvalidDerivedName,
    /// Documentation PEN `32473.*` is refused outside `.test` without explicit opt-in.
    #[error(
        "documentation PEN 32473 is refused for non-.test namespaces without --allow-documentation-pen"
    )]
    DocumentationPenDisallowed,
}

/// Validated CA and mirror Trust Anchor IDs and issuance log number.
///
/// Consistently derives:
/// - CA certificate `id-rdna-trustAnchorID`, SKI, and `id-mtcTlogPrefixURLs` default
/// - CA cosigner signed-note name (`oid/1.3.6.1.4.1.<ca-id>`) and COSE `aud`
/// - Mirror cosigner signed-note name (`oid/1.3.6.1.4.1.<mirror-id>`)
/// - Issuance log origin (`oid/1.3.6.1.4.1.<ca-id>.0.<log-number>`)
/// - Public landmark route (`/mtc/ca/<ca-id>/<log-number>/landmarks`)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaIdentity {
    ca_trust_anchor_id: TrustAnchorId,
    mirror_trust_anchor_id: TrustAnchorId,
    log_number: u16,
    ca_id_dotted: String,
    mirror_id_dotted: String,
    ca_cosigner_name: String,
    mirror_cosigner_name: String,
    log_origin: String,
}

impl CaIdentity {
    /// Validates and constructs a [`CaIdentity`].
    ///
    /// # Errors
    ///
    /// Fails closed if either Trust Anchor ID is not a valid TAI-08 `RELATIVE-OID`
    /// (`<= 32` binary bytes), if CA and mirror IDs are equal, if `log_number` is
    /// outside `1..=5`, or if any derived note name or AAD is invalid.
    pub fn new(
        ca_trust_anchor_id: &str,
        mirror_trust_anchor_id: &str,
        log_number: u16,
    ) -> Result<Self, IdentityError> {
        let ca_id = TrustAnchorId::from_dotted(ca_trust_anchor_id)
            .map_err(|_| IdentityError::InvalidTrustAnchorId { role: "ca" })?;
        let mirror_id = TrustAnchorId::from_dotted(mirror_trust_anchor_id)
            .map_err(|_| IdentityError::InvalidTrustAnchorId { role: "mirror" })?;
        if ca_id == mirror_id {
            return Err(IdentityError::DuplicateTrustAnchorId);
        }
        if !(MIN_LOG_NUMBER..=MAX_LOG_NUMBER).contains(&log_number) {
            return Err(IdentityError::InvalidLogNumber(log_number));
        }
        let min_for_log =
            pack_serial(log_number, 0).map_err(|_| IdentityError::InvalidLogNumber(log_number))?;
        if !(MIN_SERIAL..=MAX_SERIAL).contains(&min_for_log) {
            return Err(IdentityError::InvalidLogNumber(log_number));
        }
        let ca_id_dotted = ca_id.dotted();
        let mirror_id_dotted = mirror_id.dotted();
        if is_oid_prefix(&ca_id_dotted, &mirror_id_dotted)
            || is_oid_prefix(&mirror_id_dotted, &ca_id_dotted)
        {
            return Err(IdentityError::OverlappingTrustAnchorId);
        }
        let ca_cosigner_name = format!("oid/1.3.6.1.4.1.{ca_id_dotted}");
        let mirror_cosigner_name = format!("oid/1.3.6.1.4.1.{mirror_id_dotted}");
        let log_origin = format!("oid/1.3.6.1.4.1.{ca_id_dotted}.0.{log_number}");

        KeyName::new(ca_cosigner_name.clone()).map_err(|_| IdentityError::InvalidDerivedName)?;
        KeyName::new(mirror_cosigner_name.clone())
            .map_err(|_| IdentityError::InvalidDerivedName)?;
        landmarks_aad(&log_origin).map_err(|_| IdentityError::InvalidDerivedName)?;

        Ok(Self {
            ca_trust_anchor_id: ca_id,
            mirror_trust_anchor_id: mirror_id,
            log_number,
            ca_id_dotted,
            mirror_id_dotted,
            ca_cosigner_name,
            mirror_cosigner_name,
            log_origin,
        })
    }

    /// Explicit test/dev default identity (`32473.1001`, `32473.1002`, log `1`).
    #[must_use]
    pub fn documentation_default() -> Self {
        match Self::new(
            DEFAULT_CA_TRUST_ANCHOR_ID,
            DEFAULT_MIRROR_TRUST_ANCHOR_ID,
            DEFAULT_LOG_NUMBER,
        ) {
            Ok(id) => id,
            Err(_) => unreachable!("static documentation default is always valid"),
        }
    }

    /// CA Trust Anchor ID (`RELATIVE-OID` relative to `1.3.6.1.4.1`).
    #[must_use]
    pub fn ca_trust_anchor_id(&self) -> &TrustAnchorId {
        &self.ca_trust_anchor_id
    }

    /// Mirror Trust Anchor ID (`RELATIVE-OID` relative to `1.3.6.1.4.1`).
    #[must_use]
    pub fn mirror_trust_anchor_id(&self) -> &TrustAnchorId {
        &self.mirror_trust_anchor_id
    }

    /// Canonical dotted CA Trust Anchor ID (e.g., `54321.1001`).
    #[must_use]
    pub fn ca_id_dotted(&self) -> &str {
        &self.ca_id_dotted
    }

    /// Canonical dotted mirror Trust Anchor ID (e.g., `54321.1002`).
    #[must_use]
    pub fn mirror_id_dotted(&self) -> &str {
        &self.mirror_id_dotted
    }

    /// Configured issuance log number (`1..=5`).
    #[must_use]
    pub const fn log_number(&self) -> u16 {
        self.log_number
    }

    /// Signed-note key name of the CA cosigner (`oid/1.3.6.1.4.1.<ca-id>`).
    #[must_use]
    pub fn ca_cosigner_name(&self) -> &str {
        &self.ca_cosigner_name
    }

    /// Signed-note key name of the mirror cosigner (`oid/1.3.6.1.4.1.<mirror-id>`).
    #[must_use]
    pub fn mirror_cosigner_name(&self) -> &str {
        &self.mirror_cosigner_name
    }

    /// Checkpoint and `/landmarks` AAD log origin (`oid/1.3.6.1.4.1.<ca-id>.0.<log-number>`).
    #[must_use]
    pub fn log_origin(&self) -> &str {
        &self.log_origin
    }

    /// Expected COSE `aud` claim on restricted RA–CA requests.
    #[must_use]
    pub fn cose_audience(&self) -> &str {
        &self.ca_cosigner_name
    }

    /// Default HTTPS `id-mtcTlogPrefixURLs` value derived from the CA Trust Anchor ID.
    #[must_use]
    pub fn default_log_prefix(&self) -> String {
        format!("https://127.0.0.1:8700/mtc/ca/{}", self.ca_id_dotted)
    }

    /// Canonical public `/landmarks` route path (`/mtc/ca/<ca-id>/<log-number>/landmarks`).
    #[must_use]
    pub fn canonical_landmarks_path(&self) -> String {
        format!(
            "/mtc/ca/{}/{}/landmarks",
            self.ca_id_dotted, self.log_number
        )
    }

    /// Returns `true` if either the CA or mirror Trust Anchor ID uses IANA
    /// documentation PEN `32473`.
    #[must_use]
    pub fn uses_documentation_pen(&self) -> bool {
        is_documentation_pen(&self.ca_id_dotted) || is_documentation_pen(&self.mirror_id_dotted)
    }

    /// Enforces that documentation PEN `32473` is refused for non-`.test`
    /// namespaces unless `allow_documentation_pen` is explicitly enabled.
    ///
    /// # Errors
    ///
    /// Returns [`IdentityError::DocumentationPenDisallowed`] when running with
    /// PEN `32473` outside `.test` without explicit opt-in.
    pub fn validate_pen_policy(
        &self,
        issues_outside_test: bool,
        allow_documentation_pen: bool,
    ) -> Result<(), IdentityError> {
        if issues_outside_test && self.uses_documentation_pen() && !allow_documentation_pen {
            return Err(IdentityError::DocumentationPenDisallowed);
        }
        Ok(())
    }
}

impl Default for CaIdentity {
    fn default() -> Self {
        Self::documentation_default()
    }
}

fn is_documentation_pen(dotted: &str) -> bool {
    dotted == DOCUMENTATION_PEN || dotted.starts_with("32473.")
}

fn is_oid_prefix(parent: &str, child: &str) -> bool {
    child
        .strip_prefix(parent)
        .is_some_and(|rest| rest.starts_with('.'))
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn derives_consistent_names_origin_audience_and_routes() {
        let id = CaIdentity::new("54321.1001", "54321.1002", 3).expect("valid identity");
        assert_eq!(id.ca_id_dotted(), "54321.1001");
        assert_eq!(id.mirror_id_dotted(), "54321.1002");
        assert_eq!(id.log_number(), 3);
        assert_eq!(id.ca_cosigner_name(), "oid/1.3.6.1.4.1.54321.1001");
        assert_eq!(id.mirror_cosigner_name(), "oid/1.3.6.1.4.1.54321.1002");
        assert_eq!(id.log_origin(), "oid/1.3.6.1.4.1.54321.1001.0.3");
        assert_eq!(id.cose_audience(), "oid/1.3.6.1.4.1.54321.1001");
        assert_eq!(
            id.default_log_prefix(),
            "https://127.0.0.1:8700/mtc/ca/54321.1001"
        );
        assert_eq!(
            id.canonical_landmarks_path(),
            "/mtc/ca/54321.1001/3/landmarks"
        );
        assert!(!id.uses_documentation_pen());
    }

    #[test]
    fn rejects_invalid_duplicate_and_out_of_range_identities() {
        assert_eq!(
            CaIdentity::new("54321.1001", "54321.1001", 1).expect_err("duplicate"),
            IdentityError::DuplicateTrustAnchorId
        );
        assert_eq!(
            CaIdentity::new("54321.1001", "54321.1001.0.1", 1).expect_err("ca prefix of mirror"),
            IdentityError::OverlappingTrustAnchorId
        );
        assert_eq!(
            CaIdentity::new("54321.1001.0.1", "54321.1001", 1).expect_err("mirror prefix of ca"),
            IdentityError::OverlappingTrustAnchorId
        );
        // Sibling numeric prefix ("54321.100" vs "54321.1001") is NOT an OID prefix.
        assert!(CaIdentity::new("54321.100", "54321.1001", 1).is_ok());
        assert!(matches!(
            CaIdentity::new("not-an-oid", "54321.1002", 1),
            Err(IdentityError::InvalidTrustAnchorId { role: "ca" })
        ));
        assert!(matches!(
            CaIdentity::new("54321.1001", "", 1),
            Err(IdentityError::InvalidTrustAnchorId { role: "mirror" })
        ));
        // Over 32 bytes binary RELATIVE-OID (33 single-byte arcs).
        let overlong = (0..33).map(|_| "1").collect::<Vec<_>>().join(".");
        assert!(matches!(
            CaIdentity::new(&overlong, "54321.1002", 1),
            Err(IdentityError::InvalidTrustAnchorId { role: "ca" })
        ));
        assert_eq!(
            CaIdentity::new("54321.1001", "54321.1002", 0).expect_err("log 0"),
            IdentityError::InvalidLogNumber(0)
        );
        assert_eq!(
            CaIdentity::new("54321.1001", "54321.1002", 6).expect_err("log 6"),
            IdentityError::InvalidLogNumber(6)
        );
    }

    #[test]
    fn documentation_pen_policy_enforced_outside_test() {
        let doc = CaIdentity::documentation_default();
        assert!(doc.uses_documentation_pen());
        assert!(doc.validate_pen_policy(false, false).is_ok());
        assert_eq!(
            doc.validate_pen_policy(true, false)
                .expect_err("disallowed"),
            IdentityError::DocumentationPenDisallowed
        );
        assert!(doc.validate_pen_policy(true, true).is_ok());

        // Mirror using 32473 also triggers the guard.
        let mixed = CaIdentity::new("54321.1001", "32473.1002", 1).expect("mixed");
        assert!(mixed.uses_documentation_pen());
        assert!(mixed.validate_pen_policy(true, false).is_err());

        // Non-documentation PEN passes without opt-in.
        let prod = CaIdentity::new("54321.1001", "54321.1002", 1).expect("prod");
        assert!(!prod.uses_documentation_pen());
        assert!(prod.validate_pen_policy(true, false).is_ok());
    }
}
