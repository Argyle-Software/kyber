use rand_core::{TryCryptoRng, TryRngCore};

pub struct FailingRng(u64);

impl Default for FailingRng {
    fn default() -> Self {
        Self(0)
    }
}

impl TryRngCore for FailingRng {
    type Error = &'static str;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        Ok(self.try_next_u64()? as u32)
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        self.0 += 1;
        Ok(self.0)
    }

    fn try_fill_bytes(&mut self, _: &mut [u8]) -> Result<(), Self::Error> {
        Err("FailingRng does not support filling bytes")
    }
}

impl TryCryptoRng for FailingRng {}
