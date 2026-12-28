#[derive(Debug, PartialEq)]
/// Error types for the failure modes
pub enum KyberError {
    /// One or more inputs to a function are incorrectly sized, or a key failed
    /// the input checks of FIPS 203 section 7 (a public key with a coefficient
    /// not below q, or a secret key whose stored hash of the public key does
    /// not match). A likely cause of a size mismatch is two parties using
    /// different security levels while trying to negotiate a key exchange.
    InvalidInput,
    /// Error trying to fill random bytes (i.e external (hardware) RNG modules can fail).
    RandomBytesGeneration,
}

impl core::fmt::Display for KyberError {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        match *self {
            KyberError::InvalidInput => {
                write!(f, "Function input is of incorrect length or malformed")
            }
            KyberError::RandomBytesGeneration => {
                write!(f, "Random bytes generation function failed")
            }
        }
    }
}

#[cfg(feature = "std")]
impl std::error::Error for KyberError {}
