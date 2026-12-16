//! Bounds-checked little-endian reads. Nothing here can panic.

use crate::error::PeError;

#[derive(Clone, Copy)]
pub(crate) struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Reader { data }
    }

    pub(crate) fn bytes(&self, offset: usize, len: usize) -> Result<&'a [u8], PeError> {
        offset
            .checked_add(len)
            .and_then(|end| self.data.get(offset..end))
            .ok_or(PeError::OutOfBounds { offset, len })
    }

    fn array<const N: usize>(&self, offset: usize) -> Result<[u8; N], PeError> {
        let bytes = self.bytes(offset, N)?;
        <[u8; N]>::try_from(bytes).map_err(|_| PeError::OutOfBounds { offset, len: N })
    }

    pub(crate) fn u8(&self, offset: usize) -> Result<u8, PeError> {
        Ok(self.array::<1>(offset)?[0])
    }

    pub(crate) fn u16(&self, offset: usize) -> Result<u16, PeError> {
        Ok(u16::from_le_bytes(self.array(offset)?))
    }

    pub(crate) fn u32(&self, offset: usize) -> Result<u32, PeError> {
        Ok(u32::from_le_bytes(self.array(offset)?))
    }

    pub(crate) fn u64(&self, offset: usize) -> Result<u64, PeError> {
        Ok(u64::from_le_bytes(self.array(offset)?))
    }
}

/// `a + b` for file offsets, reporting overflow as an error.
pub(crate) fn add(a: usize, b: usize) -> Result<usize, PeError> {
    a.checked_add(b).ok_or(PeError::Invalid("offset overflow"))
}

/// Byte size of a table of `count` entries, each `width` bytes wide.
pub(crate) fn table_len(count: u32, width: usize) -> Result<usize, PeError> {
    usize::try_from(count)
        .ok()
        .and_then(|n| n.checked_mul(width))
        .ok_or(PeError::Invalid("table size overflow"))
}
