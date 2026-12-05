//! A random source that yields exactly the bytes it was given.
//!
//! Some implementations take ML-DSA's `rnd` or SLH-DSA's `opt_rand` from a random source rather
//! than as an argument. Handing them a `Fixed` source with the test's value makes every
//! implementation sign with the same randomness, so their signatures can be compared byte for
//! byte. After the call the adapter checks that exactly the expected number of bytes was drawn;
//! a different count would mean the value did not reach the algorithm as `rnd`.

use core::fmt;
use core::num::NonZeroU32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Exhausted;

impl fmt::Display for Exhausted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("fixed random source exhausted")
    }
}

impl core::error::Error for Exhausted {}

pub struct Fixed {
    data: Vec<u8>,
    pos: usize,
    overdrawn: bool,
}

impl Fixed {
    pub fn new(bytes: &[u8]) -> Self {
        Fixed {
            data: bytes.to_vec(),
            pos: 0,
            overdrawn: false,
        }
    }

    fn take(&mut self, dst: &mut [u8]) -> Result<(), Exhausted> {
        let end = self.pos.checked_add(dst.len()).ok_or(Exhausted)?;
        if end > self.data.len() {
            self.overdrawn = true;
            return Err(Exhausted);
        }
        dst.copy_from_slice(&self.data[self.pos..end]);
        self.pos = end;
        Ok(())
    }

    /// True when exactly all the given bytes were drawn and nothing more was asked for.
    pub fn drained_exactly(&self) -> bool {
        !self.overdrawn && self.pos == self.data.len()
    }
}

impl rand_core_010::TryRng for Fixed {
    type Error = Exhausted;

    fn try_next_u32(&mut self) -> Result<u32, Exhausted> {
        let mut b = [0u8; 4];
        self.take(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Exhausted> {
        let mut b = [0u8; 8];
        self.take(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Exhausted> {
        self.take(dst)
    }
}

impl rand_core_010::TryCryptoRng for Fixed {}

fn rand06_error() -> rand_core_06::Error {
    match NonZeroU32::new(rand_core_06::Error::CUSTOM_START) {
        Some(code) => rand_core_06::Error::from(code),
        None => unreachable!("CUSTOM_START is non-zero"),
    }
}

impl rand_core_06::RngCore for Fixed {
    fn next_u32(&mut self) -> u32 {
        let mut b = [0u8; 4];
        rand_core_06::RngCore::fill_bytes(self, &mut b);
        u32::from_le_bytes(b)
    }

    fn next_u64(&mut self) -> u64 {
        let mut b = [0u8; 8];
        rand_core_06::RngCore::fill_bytes(self, &mut b);
        u64::from_le_bytes(b)
    }

    /// The infallible form cannot report exhaustion: it fills zeros and records the overdraw,
    /// which `drained_exactly` then reports.
    fn fill_bytes(&mut self, dst: &mut [u8]) {
        if self.take(dst).is_err() {
            dst.fill(0);
        }
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), rand_core_06::Error> {
        self.take(dst).map_err(|_| rand06_error())
    }
}

impl rand_core_06::CryptoRng for Fixed {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yields_exactly_its_bytes() {
        let mut r = Fixed::new(&[1, 2, 3, 4, 5]);
        let mut a = [0u8; 2];
        rand_core_010::TryRng::try_fill_bytes(&mut r, &mut a).expect("two bytes");
        assert_eq!(a, [1, 2]);
        assert!(!r.drained_exactly());
        let mut b = [0u8; 3];
        rand_core_06::RngCore::try_fill_bytes(&mut r, &mut b).expect("three bytes");
        assert_eq!(b, [3, 4, 5]);
        assert!(r.drained_exactly());
        assert!(rand_core_010::TryRng::try_fill_bytes(&mut r, &mut [0u8; 1]).is_err());
        assert!(!r.drained_exactly());
    }
}
