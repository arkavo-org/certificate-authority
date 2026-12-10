use der::{Decode, Encode, Header, Tag};

use crate::Error;

/// Split a DER value into its header, contents, and unparsed suffix.
pub(crate) fn split_tlv(bytes: &[u8]) -> Result<(Header, &[u8], &[u8]), Error> {
    let (header, rest) = Header::from_der_partial(bytes)?;
    let len = usize::try_from(header.length()).map_err(|_| Error::Truncated)?;
    if rest.len() < len {
        return Err(Error::Truncated);
    }
    let (contents, trailing) = rest.split_at(len);
    Ok((header, contents, trailing))
}

/// Contents octets of a DER SEQUENCE that fills `bytes`.
pub(crate) fn sequence_contents(bytes: &[u8]) -> Result<&[u8], Error> {
    let (header, contents, trailing) = split_tlv(bytes)?;
    if header.tag() != Tag::Sequence {
        return Err(Error::Invalid);
    }
    if !trailing.is_empty() {
        return Err(Error::Trailing);
    }
    Ok(contents)
}

/// Wrap `contents` in a canonical DER SEQUENCE header.
pub(crate) fn wrap_sequence(contents: &[u8]) -> Result<Vec<u8>, Error> {
    let length = der::Length::try_from(contents.len()).map_err(|_| Error::EntryTooLarge)?;
    let mut out = Vec::new();
    Header::new(Tag::Sequence, length).encode(&mut out)?;
    out.extend_from_slice(contents);
    Ok(out)
}

/// Decode `bytes` and reject a value whose re-encoding differs.
pub(crate) fn decode_canonical<'a, T>(bytes: &'a [u8]) -> Result<T, Error>
where
    T: Decode<'a, Error = der::Error> + Encode,
{
    let value = T::from_der(bytes).map_err(der_error)?;
    if value.to_der()? != bytes {
        return Err(Error::NonCanonical);
    }
    Ok(value)
}

fn der_error(err: der::Error) -> Error {
    // `from_der` reports leftover bytes as a DER error. Callers treat that as a hard failure.
    if matches!(err.kind(), der::ErrorKind::TrailingData { .. }) {
        Error::Trailing
    } else {
        Error::Der(err)
    }
}
