// Copyright (c) 2025 Cloudflare, Inc.
// Licensed under the BSD-3-Clause license found in the LICENSE file or at https://opensource.org/licenses/BSD-3-Clause

//! ASN.1 RELATIVE-OID contents, base-128 per X.690 §8.20.
//!
//! The encoder is the Cloudflare `relative_oid` implementation, extended so an
//! arc can hold a landmark index up to 2^48−1.

use std::str::FromStr;

use crate::Error;

/// Contents octets of a RELATIVE-OID.
///
/// Accepts any canonical base-128 RELATIVE-OID up to 255 bytes, including arcs
/// larger than `u64::MAX` (required by TAI §8 and PLANTS-09 §6.2 for GREASE /
/// unrecognized cosigners).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelativeOid {
    ber: Vec<u8>,
}

impl RelativeOid {
    /// Encode `arcs` in base-128.
    ///
    /// # Errors
    ///
    /// Fails when `arcs` is empty or the encoding is longer than 255 bytes.
    pub fn from_arcs(arcs: &[u64]) -> Result<Self, Error> {
        if arcs.is_empty() {
            return Err(Error::TrustAnchor);
        }
        let mut ber = Vec::new();
        for arc in arcs {
            encode_arc(*arc, &mut ber)?;
        }
        if ber.len() > 255 {
            return Err(Error::TrustAnchor);
        }
        Ok(Self { ber })
    }

    /// Decode contents octets, rejecting non-canonical or truncated base-128.
    ///
    /// # Errors
    ///
    /// Fails on an empty value, an unfinished arc, an overlong value (> 255
    /// bytes), or a non-canonical encoding (leading `0x80` on an arc).
    pub fn from_contents(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.is_empty() || bytes.len() > 255 {
            return Err(Error::TrustAnchor);
        }
        let mut index = 0;
        while index < bytes.len() {
            if bytes[index] == 0x80 {
                return Err(Error::NonCanonical);
            }
            loop {
                if index >= bytes.len() {
                    return Err(Error::Truncated);
                }
                let byte = bytes[index];
                index = index.saturating_add(1);
                if byte & 0x80 == 0 {
                    break;
                }
            }
        }
        Ok(Self {
            ber: bytes.to_vec(),
        })
    }

    /// Contents octets.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.ber
    }

    /// Decoded arcs if every arc fits in `u64`.
    #[must_use]
    pub fn arcs(&self) -> Option<Vec<u64>> {
        let mut arcs = Vec::new();
        let mut index = 0;
        while index < self.ber.len() {
            let mut value = 0u64;
            loop {
                let byte = *self.ber.get(index)?;
                index = index.saturating_add(1);
                if value > u64::MAX >> 7 {
                    return None;
                }
                value = (value << 7) | u64::from(byte & 0x7f);
                if byte & 0x80 == 0 {
                    arcs.push(value);
                    break;
                }
            }
        }
        Some(arcs)
    }
}

/// Landmark numbers reach 2^48−1, which does not fit in the `u32` encoder this was copied from.
fn encode_arc(arc: u64, ber: &mut Vec<u8>) -> Result<(), Error> {
    for j in (0u32..=9).rev() {
        // Skip only leading zero groups. A zero group below a non-zero one must be written,
        // so the test uses the unmasked shifted value.
        let group = arc >> (j * 7);
        if group != 0 || j == 0 {
            let Ok(mut to_write) = u8::try_from(group & 0x7f) else {
                return Err(Error::TrustAnchor);
            };
            if j != 0 {
                to_write |= 0x80;
            }
            ber.push(to_write);
        }
    }
    Ok(())
}

fn parse_component(part: &str) -> Result<u64, Error> {
    if part.is_empty() || !part.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Error::TrustAnchor);
    }
    if part.len() > 1 && part.starts_with('0') {
        return Err(Error::TrustAnchor);
    }
    part.parse::<u64>().map_err(|_| Error::TrustAnchor)
}

fn format_arc_bytes(arc: &[u8], f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    // Base-128 big-endian bytes to decimal digits (little-endian in `digits`).
    let mut digits: Vec<u8> = vec![0];
    for &byte in arc {
        let mut carry = u16::from(byte & 0x7f);
        for d in &mut digits {
            let val = u16::from(*d) * 128 + carry;
            *d = u8::try_from(val % 10).unwrap_or(0);
            carry = val / 10;
        }
        while carry > 0 {
            digits.push(u8::try_from(carry % 10).unwrap_or(0));
            carry /= 10;
        }
    }
    for &d in digits.iter().rev() {
        write!(f, "{d}")?;
    }
    Ok(())
}

impl std::fmt::Display for RelativeOid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut index = 0;
        let mut first = true;
        while index < self.ber.len() {
            let start = index;
            while index < self.ber.len() && self.ber[index] & 0x80 != 0 {
                index = index.saturating_add(1);
            }
            if index >= self.ber.len() {
                break;
            }
            index = index.saturating_add(1);
            if !first {
                write!(f, ".")?;
            }
            first = false;
            format_arc_bytes(&self.ber[start..index], f)?;
        }
        Ok(())
    }
}

impl FromStr for RelativeOid {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if s.is_empty() {
            return Err(Error::TrustAnchor);
        }
        let mut arcs = Vec::new();
        for part in s.split('.') {
            arcs.push(parse_component(part)?);
        }
        Self::from_arcs(&arcs)
    }
}

#[cfg(test)]
mod tests {
    use der::asn1::ObjectIdentifier;
    use der::{Any, Encode, Tag};

    use super::*;

    fn check_arc(arc: u64) -> Result<(), Error> {
        let relative = RelativeOid::from_arcs(&[arc])?;
        assert_eq!(
            RelativeOid::from_contents(relative.as_bytes())?.as_bytes(),
            relative.as_bytes()
        );
        if let Ok(arc32) = u32::try_from(arc) {
            let oid = ObjectIdentifier::from_arcs([1, 2, arc32]).map_err(|_| Error::Invalid)?;
            assert_eq!(relative.as_bytes(), &oid.as_bytes()[1..], "arc {arc}");
        }
        Ok(())
    }

    #[test]
    fn encode_tagged() -> Result<(), Error> {
        let relative_oid = RelativeOid::from_str("13335.2")?;
        let any = Any::new(Tag::RelativeOid, relative_oid.as_bytes())?;
        assert_eq!(any.to_der()?, b"\x0d\x03\xe8\x17\x02");
        Ok(())
    }

    #[test]
    fn encode_string() -> Result<(), Error> {
        let relative_oid = RelativeOid::from_str("13335.2")?;
        assert_eq!(relative_oid.to_string(), "13335.2");
        Ok(())
    }

    #[test]
    fn encoding_matches_const_oid() -> Result<(), Error> {
        for arc in 0..2048u64 {
            check_arc(arc)?;
        }
        for shift in 0..10 {
            let base = 1u64 << (7 * shift);
            for arc in [base.saturating_sub(1), base, base.saturating_add(1)] {
                check_arc(arc)?;
            }
        }
        check_arc(u64::from(u32::MAX))?;
        check_arc((1u64 << 48) - 1)?;
        check_arc(u64::MAX)?;
        Ok(())
    }

    #[test]
    fn zero_group_below_nonzero_group_is_kept() -> Result<(), Error> {
        let cases: [(&str, &[u8]); 4] = [
            ("32768", &[0x82, 0x80, 0x00]),
            ("256", &[0x82, 0x00]),
            ("16384", &[0x81, 0x80, 0x00]),
            (
                "44363.49.32768",
                &[0x82, 0xda, 0x4b, 0x31, 0x82, 0x80, 0x00],
            ),
        ];
        for (text, bytes) in cases {
            assert_eq!(RelativeOid::from_str(text)?.as_bytes(), bytes, "{text}");
        }
        Ok(())
    }

    #[test]
    fn decode_string_encode_bytes() -> Result<(), Error> {
        let cases: [(&str, &[u8]); 4] = [
            ("237", &[129, 109]),
            ("1.2.3.4", &[1, 2, 3, 4]),
            ("13335.2", &[232, 23, 2]),
            ("44363.48.10", &[130, 218, 75, 48, 10]),
        ];
        for (text, bytes) in cases {
            assert_eq!(RelativeOid::from_str(text)?.as_bytes(), bytes);
            assert_eq!(RelativeOid::from_contents(bytes)?.to_string(), text);
        }
        Ok(())
    }

    #[test]
    fn rejects_non_canonical_and_truncated() {
        assert!(RelativeOid::from_contents(&[]).is_err());
        assert!(RelativeOid::from_contents(&[0x80, 0x01]).is_err());
        assert!(RelativeOid::from_contents(&[0x81]).is_err());
        assert!(RelativeOid::from_str("01").is_err());
        assert!(RelativeOid::from_str("").is_err());
        assert!(RelativeOid::from_str("1.").is_err());
        assert!(RelativeOid::from_str(".1").is_err());
        assert!(RelativeOid::from_str("1..2").is_err());
    }

    #[test]
    fn accepts_arcs_larger_than_u64_max() -> Result<(), Error> {
        // TAI Appendix B: 32473.(2^64) = 81 fd 59 82 80 80 80 80 80 80 80 80 00
        let bytes = [
            0x81, 0xfd, 0x59, 0x82, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00,
        ];
        let oid = RelativeOid::from_contents(&bytes)?;
        assert_eq!(oid.as_bytes(), &bytes);
        assert_eq!(oid.to_string(), "32473.18446744073709551616");
        assert!(oid.arcs().is_none());
        Ok(())
    }
}
