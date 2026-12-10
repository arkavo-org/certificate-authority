//! `MTCLogEntry` in the TLS presentation of PLANTS §5.2.1.

use crate::Error;
use crate::tbs::TbsCertificateLogEntry;
use crate::tls::{Cursor, push_u16, push_vec_u16};

/// `null_entry`.
pub const NULL_ENTRY: u16 = 0;

/// `tbs_cert_entry`.
pub const TBS_CERT_ENTRY: u16 = 1;

/// Maximum encoded entry size.
pub const MAX_ENTRY_LEN: usize = 65535;

/// One log-entry extension. Types are not interpreted; order is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MtcLogEntryExtension {
    /// Extension type code.
    pub extension_type: u16,
    /// Extension data, excluding its length prefix.
    pub data: Vec<u8>,
}

/// Body selected by `MTCLogEntryType`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MtcLogEntryBody {
    /// `null_entry`: no further bytes.
    Null,
    /// `tbs_cert_entry`: contents octets of a [`TbsCertificateLogEntry`](crate::TbsCertificateLogEntry).
    Tbs(Box<TbsCertificateLogEntry>),
}

/// One issuance-log record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MtcLogEntry {
    /// Extensions in ascending unique `extension_type` order.
    pub extensions: Vec<MtcLogEntryExtension>,
    /// Entry type and body.
    pub body: MtcLogEntryBody,
}

impl MtcLogEntry {
    /// Encode the TLS presentation.
    ///
    /// # Errors
    ///
    /// Fails when extensions are unordered, the body is invalid, or the encoding exceeds 65535 bytes.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut out = Vec::new();
        encode_extensions(&mut out, &self.extensions)?;
        match &self.body {
            MtcLogEntryBody::Null => push_u16(&mut out, NULL_ENTRY),
            MtcLogEntryBody::Tbs(tbs) => {
                push_u16(&mut out, TBS_CERT_ENTRY);
                out.extend_from_slice(&tbs.contents()?);
            }
        }
        if out.len() > MAX_ENTRY_LEN {
            return Err(Error::EntryTooLarge);
        }
        Ok(out)
    }

    /// Decode an entry whose length is already known.
    ///
    /// # Errors
    ///
    /// Fails on a truncated field, trailing bytes after `null_entry`, an unknown type,
    /// unordered extensions, or a non-canonical certificate body.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() > MAX_ENTRY_LEN {
            return Err(Error::EntryTooLarge);
        }
        let mut cursor = Cursor::new(bytes);
        let extensions = decode_extensions(cursor.vec_u16()?)?;
        let body = match cursor.u16()? {
            NULL_ENTRY => {
                cursor.finish()?;
                MtcLogEntryBody::Null
            }
            TBS_CERT_ENTRY => MtcLogEntryBody::Tbs(Box::new(
                TbsCertificateLogEntry::from_contents(cursor.rest())?,
            )),
            _ => return Err(Error::Invalid),
        };
        Ok(Self { extensions, body })
    }

    /// Leaf hash: SHA-256(`0x00` || entry), via `tlog_core::record_hash`.
    ///
    /// # Errors
    ///
    /// Fails when the entry cannot be encoded.
    pub fn record_hash(&self) -> Result<tlog_core::Hash, Error> {
        Ok(tlog_core::record_hash(&self.encode()?))
    }
}

pub(crate) fn encode_extensions(
    out: &mut Vec<u8>,
    extensions: &[MtcLogEntryExtension],
) -> Result<(), Error> {
    let mut body = Vec::new();
    let mut previous: Option<u16> = None;
    for extension in extensions {
        if let Some(seen) = previous {
            if extension.extension_type == seen {
                return Err(Error::Duplicate);
            }
            if extension.extension_type < seen {
                return Err(Error::Order);
            }
        }
        previous = Some(extension.extension_type);
        push_u16(&mut body, extension.extension_type);
        push_vec_u16(&mut body, &extension.data)?;
    }
    push_vec_u16(out, &body)
}

pub(crate) fn decode_extensions(bytes: &[u8]) -> Result<Vec<MtcLogEntryExtension>, Error> {
    let mut cursor = Cursor::new(bytes);
    let mut extensions = Vec::new();
    let mut previous: Option<u16> = None;
    while !cursor.is_empty() {
        let extension_type = cursor.u16()?;
        if let Some(seen) = previous {
            if extension_type == seen {
                return Err(Error::Duplicate);
            }
            if extension_type < seen {
                return Err(Error::Order);
            }
        }
        previous = Some(extension_type);
        extensions.push(MtcLogEntryExtension {
            extension_type,
            data: cursor.vec_u16()?.to_vec(),
        });
    }
    Ok(extensions)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn null_entry_round_trip_and_trailing_byte() -> Result<(), Error> {
        let entry = MtcLogEntry {
            extensions: Vec::new(),
            body: MtcLogEntryBody::Null,
        };
        assert_eq!(entry.encode()?, [0x00, 0x00, 0x00, 0x00]);
        assert_eq!(MtcLogEntry::decode(&entry.encode()?)?, entry);
        assert!(MtcLogEntry::decode(&[0x00, 0x00, 0x00, 0x00, 0xff]).is_err());
        assert!(MtcLogEntry::decode(&[0x00; 65536]).is_err());
        Ok(())
    }

    #[test]
    fn extension_order_and_size() -> Result<(), Error> {
        let ordered = MtcLogEntry {
            extensions: vec![
                MtcLogEntryExtension {
                    extension_type: 1,
                    data: vec![0x0a],
                },
                MtcLogEntryExtension {
                    extension_type: 2,
                    data: Vec::new(),
                },
            ],
            body: MtcLogEntryBody::Null,
        };
        assert_eq!(MtcLogEntry::decode(&ordered.encode()?)?, ordered);
        let swapped = MtcLogEntry {
            extensions: vec![ordered.extensions[1].clone(), ordered.extensions[0].clone()],
            body: MtcLogEntryBody::Null,
        };
        assert!(matches!(swapped.encode(), Err(Error::Order)));
        let duplicate = MtcLogEntry {
            extensions: vec![
                MtcLogEntryExtension {
                    extension_type: 1,
                    data: Vec::new(),
                },
                MtcLogEntryExtension {
                    extension_type: 1,
                    data: Vec::new(),
                },
            ],
            body: MtcLogEntryBody::Null,
        };
        assert!(matches!(duplicate.encode(), Err(Error::Duplicate)));

        let huge = MtcLogEntry {
            extensions: vec![MtcLogEntryExtension {
                extension_type: 1,
                data: vec![0; 65528],
            }],
            body: MtcLogEntryBody::Null,
        };
        assert!(matches!(huge.encode(), Err(Error::EntryTooLarge)));
        let boundary = MtcLogEntry {
            extensions: vec![MtcLogEntryExtension {
                extension_type: 1,
                data: vec![0; 65527],
            }],
            body: MtcLogEntryBody::Null,
        };
        let encoded = boundary.encode()?;
        assert_eq!(encoded.len(), 65535);
        assert_eq!(MtcLogEntry::decode(&encoded)?, boundary);
        Ok(())
    }

    #[test]
    fn unknown_entry_type_is_rejected() {
        assert!(matches!(
            MtcLogEntry::decode(&[0x00, 0x00, 0x00, 0x02]),
            Err(Error::Invalid)
        ));
    }
}
