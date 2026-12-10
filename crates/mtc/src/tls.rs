use crate::Error;

/// Cursor over a TLS presentation-language encoding.
pub(crate) struct Cursor<'a> {
    input: &'a [u8],
}

impl<'a> Cursor<'a> {
    pub(crate) fn new(input: &'a [u8]) -> Self {
        Self { input }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.input.is_empty()
    }

    pub(crate) fn rest(&self) -> &'a [u8] {
        self.input
    }

    pub(crate) fn finish(self) -> Result<(), Error> {
        if self.input.is_empty() {
            Ok(())
        } else {
            Err(Error::Trailing)
        }
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if self.input.len() < n {
            return Err(Error::Truncated);
        }
        let (head, tail) = self.input.split_at(n);
        self.input = tail;
        Ok(head)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, Error> {
        let bytes = self.take(1)?;
        Ok(bytes[0])
    }

    pub(crate) fn u16(&mut self) -> Result<u16, Error> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    pub(crate) fn u48(&mut self) -> Result<u64, Error> {
        let bytes = self.take(6)?;
        let mut value = 0u64;
        for byte in bytes {
            value = (value << 8) | u64::from(*byte);
        }
        Ok(value)
    }

    pub(crate) fn vec_u16(&mut self) -> Result<&'a [u8], Error> {
        let len = usize::from(self.u16()?);
        self.take(len)
    }

    pub(crate) fn vec_u24(&mut self) -> Result<&'a [u8], Error> {
        let bytes = self.take(3)?;
        let len =
            (usize::from(bytes[0]) << 16) | (usize::from(bytes[1]) << 8) | usize::from(bytes[2]);
        self.take(len)
    }
}

pub(crate) fn push_u16(out: &mut Vec<u8>, value: u16) {
    out.extend(value.to_be_bytes());
}

pub(crate) fn push_u48(out: &mut Vec<u8>, value: u64) -> Result<(), Error> {
    if value > 0x0000_ffff_ffff_ffff {
        return Err(Error::Proof);
    }
    let bytes = value.to_be_bytes();
    out.extend_from_slice(&bytes[2..]);
    Ok(())
}

pub(crate) fn push_vec_u16(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Error> {
    let len = u16::try_from(bytes.len()).map_err(|_| Error::EntryTooLarge)?;
    push_u16(out, len);
    out.extend_from_slice(bytes);
    Ok(())
}

pub(crate) fn push_vec_u24(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), Error> {
    let len = u32::try_from(bytes.len()).map_err(|_| Error::Proof)?;
    if len > 0x00ff_ffff {
        return Err(Error::Proof);
    }
    let be = len.to_be_bytes();
    out.extend_from_slice(&be[1..]);
    out.extend_from_slice(bytes);
    Ok(())
}
