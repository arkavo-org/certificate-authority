//! Trust anchor identifiers as RELATIVE-OID contents relative to `1.3.6.1.4.1`.

use std::str::FromStr;

use der::asn1::Any;
use der::{Decode, Encode, Tag, Tagged};
use x509_cert::attr::AttributeTypeAndValue;
use x509_cert::name::{Name, RdnSequence, RelativeDistinguishedName};

use crate::Error;
use crate::alg::ID_RDNA_TRUST_ANCHOR_ID;
use crate::relative_oid::RelativeOid;

/// TAI §4 caps the binary identifier at 32 bytes. PLANTS writes a one-byte length.
pub const MAX_TRUST_ANCHOR_LEN: usize = 32;

/// Binary trust anchor identifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustAnchorId {
    oid: RelativeOid,
}

impl TrustAnchorId {
    /// Parse a dotted identifier such as `32473.1001`.
    ///
    /// # Errors
    ///
    /// Fails when the text is not a relative OID or the contents exceed 32 bytes.
    pub fn from_dotted(text: &str) -> Result<Self, Error> {
        Self::from_oid(RelativeOid::from_str(text)?)
    }

    /// Decode RELATIVE-OID contents.
    ///
    /// # Errors
    ///
    /// Fails when `bytes` is empty, longer than 32 bytes, or not canonical base-128.
    pub fn from_contents(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.is_empty() || bytes.len() > MAX_TRUST_ANCHOR_LEN {
            return Err(Error::TrustAnchor);
        }
        Self::from_oid(RelativeOid::from_contents(bytes)?)
    }

    fn from_oid(oid: RelativeOid) -> Result<Self, Error> {
        if oid.as_bytes().is_empty() || oid.as_bytes().len() > MAX_TRUST_ANCHOR_LEN {
            return Err(Error::TrustAnchor);
        }
        Ok(Self { oid })
    }

    /// RELATIVE-OID contents octets.
    #[must_use]
    pub fn contents(&self) -> &[u8] {
        self.oid.as_bytes()
    }

    /// Dotted form, relative to `1.3.6.1.4.1`.
    #[must_use]
    pub fn dotted(&self) -> String {
        self.oid.to_string()
    }

    /// PKIX DN: one RDN, `id-rdna-trustAnchorID`, value the DER RELATIVE-OID.
    ///
    /// # Errors
    ///
    /// Fails when the name cannot be encoded.
    pub fn distinguished_name(&self) -> Result<Name, Error> {
        let mut rdn = RelativeDistinguishedName::default();
        let value = Any::new(Tag::RelativeOid, self.contents().to_vec())?;
        rdn.insert(AttributeTypeAndValue {
            oid: ID_RDNA_TRUST_ANCHOR_ID,
            value,
        })?;
        let mut rdns = RdnSequence::default();
        rdns.push(rdn);
        Name::from_der(&rdns.to_der()?).map_err(Error::from)
    }

    /// Decode a canonical PKIX trust-anchor distinguished name.
    ///
    /// # Errors
    ///
    /// Fails when `name` is not a single-RDN `id-rdna-trustAnchorID` carrying a
    /// canonical `RELATIVE-OID` of 1..=32 bytes.
    pub fn from_distinguished_name(name: &Name) -> Result<Self, Error> {
        let mut rdns = name.iter_rdn();
        let Some(rdn) = rdns.next() else {
            return Err(Error::Certificate);
        };
        if rdns.next().is_some() {
            return Err(Error::Certificate);
        }
        let mut attrs = rdn.iter();
        let Some(attr) = attrs.next() else {
            return Err(Error::Certificate);
        };
        if attrs.next().is_some()
            || attr.oid != ID_RDNA_TRUST_ANCHOR_ID
            || attr.value.tag() != Tag::RelativeOid
        {
            return Err(Error::Certificate);
        }
        let id = Self::from_contents(attr.value.value())?;
        if id.distinguished_name()?.to_der()? != name.to_der()? {
            return Err(Error::NonCanonical);
        }
        Ok(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ca_id_contents_and_dn() -> Result<(), Error> {
        let id = TrustAnchorId::from_dotted("32473.1001")?;
        assert_eq!(id.contents(), &[0x81, 0xfd, 0x59, 0x87, 0x69]);
        assert_eq!(
            TrustAnchorId::from_contents(id.contents())?.dotted(),
            "32473.1001"
        );
        assert_eq!(
            id.distinguished_name()?.to_string(),
            "1.3.6.1.5.5.7.25.3=#0d0581fd598769"
        );
        assert_eq!(
            TrustAnchorId::from_dotted("32473.1002")?.contents(),
            &[0x81, 0xfd, 0x59, 0x87, 0x6a]
        );
        assert_eq!(
            TrustAnchorId::from_dotted("32473.1")?.contents(),
            &[0x81, 0xfd, 0x59, 0x01]
        );
        assert_eq!(
            TrustAnchorId::from_dotted("32473.1001.0.1")?.contents(),
            &[0x81, 0xfd, 0x59, 0x87, 0x69, 0x00, 0x01]
        );
        Ok(())
    }

    #[test]
    fn rejects_overlong_contents() {
        assert!(TrustAnchorId::from_contents(&[]).is_err());
        assert!(TrustAnchorId::from_contents(&[0x01; 32]).is_ok());
        assert!(TrustAnchorId::from_contents(&[0x01; 33]).is_err());
        assert!(TrustAnchorId::from_contents(&[0x80, 0x01]).is_err());
    }
}
