//! The one wire format of the records kept between builds: a `u32` length
//! in little endian and the bytes, and a reader of those and of the plain
//! integers beside them. Every record on disk (the stat index, the COPY
//! index's stamps, hashes, sums and layers, the walk's known entries) is
//! written and read through this, so one file's format is one code.

/// Appends `b` as a `u32` length and its bytes.
pub(crate) fn put(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_le_bytes());
    out.extend_from_slice(b);
}

/// Reads what [`put`] wrote, and little-endian integers.
pub(crate) struct Reader<'a>(pub &'a [u8]);

impl<'a> Reader<'a> {
    /// The next `n` bytes, or None if there are fewer.
    pub fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }

    pub fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    pub fn i64(&mut self) -> Option<i64> {
        Some(i64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }

    pub fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }

    /// The bytes of one [`put`]: a `u32` length, then that many bytes.
    pub fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = u32::from_le_bytes(self.take(4)?.try_into().ok()?) as usize;
        self.take(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bytes_round_trip_and_a_short_read_is_none() {
        let mut out = Vec::new();
        put(&mut out, b"abc");
        put(&mut out, b"");
        out.extend_from_slice(&7u64.to_le_bytes());
        out.extend_from_slice(&(-2i64).to_le_bytes());
        out.extend_from_slice(&9u32.to_le_bytes());
        let mut r = Reader(&out);
        assert_eq!(r.bytes(), Some(b"abc".as_slice()));
        assert_eq!(r.bytes(), Some(b"".as_slice()));
        assert_eq!(r.u64(), Some(7));
        assert_eq!(r.i64(), Some(-2));
        assert_eq!(r.u32(), Some(9));
        assert!(r.0.is_empty());
        assert_eq!(r.u32(), None);
        let mut r = Reader(&[3, 0, 0, 0, b'a', b'b']);
        assert_eq!(r.bytes(), None, "a length past the end is a short read");
        assert_eq!(r.u32(), None);
    }
}
