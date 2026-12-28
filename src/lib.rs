//! # Kyber / ML-KEM
//!
//! A rust implementation of ML-KEM, the Module-Lattice-Based Key-Encapsulation
//! Mechanism standardised by NIST in [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203)
//! and formerly known as Kyber. It follows the
//! [C reference implementation](https://github.com/pq-crystals/kyber/tree/standard)
//! and is tested against its vectors.
//!
//! This library:
//! * Is no_std compatible and uses no allocations, suitable for embedded devices.
//! * The reference files contain no unsafe code.
//! * On x86_64 platforms uses an optimized avx2 version by default.
//! * Compiles to WASM using wasm-bindgen.
//!
//! ## Features
//! If no security level is set then kyber768 (ML-KEM-768) is used, this is roughly equivalent to AES-192. See below for setting other levels.
//! A compile-time error is raised if more than one level is specified. Besides that all other features can be mixed as needed:
//!
//! | Feature   | Description                                                                                                                                                                |
//! |-----------|----------------------------------------------------------------------------------------------------------------------------------------------------------------------------|
//! | kyber512  | Enables ML-KEM-512, with a security level roughly equivalent to AES-128.                                                                                                |
//! | kyber1024 | Enables ML-KEM-1024, with a security level roughly equivalent to AES-256.                   |
//! | 90s       | 90's mode uses SHA2 and AES-CTR as a replacement for SHAKE and SHA-3. Not ML-KEM, see [below](#90s-mode). |
//! | avx2      | On x86_64 platforms enable the optimized version. This flag is will cause a compile error on other architectures. |
//! | wasm      | For compiling to WASM targets. |
//! | nasm | Uses Netwide Assembler avx2 code instead of GAS for portability. Requires a nasm compiler: <https://www.nasm.us/> |
//! | zeroize | This will zero out the key exchange structs on drop using the [zeroize](https://docs.rs/zeroize/latest/zeroize/) crate |
//! | std | Enable the standard library |
//!
//! ## Usage
//!
//! For optimisations on x86 platforms enable the `avx2` feature and the following RUSTFLAGS:
//!
//! ```shell
//! export RUSTFLAGS="-C target-feature=+aes,+avx2,+sse2,+sse4.1,+bmi2,+popcnt"
//! ```
//!
//! ```
//! use pqc_kyber::*;
//! ```
//!
//! ##### Key Encapsulation
//! ```
//! # use pqc_kyber::*;
//! # fn main() -> Result<(),KyberError> {
//! # let mut rng = rand::thread_rng();
//! // Generate Keypair
//! let keys_bob = keypair(&mut rng)?;
//!
//! // Alice encapsulates a shared secret using Bob's public key
//! let (ciphertext, shared_secret_alice) = encapsulate(&keys_bob.public, &mut rng)?;
//!
//! // Bob decapsulates a shared secret using the ciphertext sent by Alice
//! let shared_secret_bob = decapsulate(&ciphertext, &keys_bob.secret)?;
//!
//! assert_eq!(shared_secret_alice, shared_secret_bob);
//! # Ok(()) }
//! ```
//!
//! Keys can also be expanded from a 64 byte seed with [derive()], the seed
//! form of the decapsulation key from FIPS 203 section 3.3.
//!
//! Higher level functions offering unilateral or mutual authentication.
//! These key exchanges come from the Kyber round 3 reference code and are
//! not part of FIPS 203.
//!
//! #### Unilaterally Authenticated Key Exchange
//! ```
//! # use pqc_kyber::*;
//! # fn main() -> Result<(),KyberError> {
//! let mut rng = rand::thread_rng();
//!
//! // Initialize the key exchange structs
//! let mut alice = Uake::new();
//! let mut bob = Uake::new();
//!
//! // Generate Keypairs
//! let alice_keys = keypair(&mut rng)?;
//! let bob_keys = keypair(&mut rng)?;
//!
//! // Alice initiates key exchange
//! let client_init = alice.client_init(&bob_keys.public, &mut rng)?;
//!
//! // Bob authenticates and responds
//! let server_send = bob.server_receive(
//!   client_init, &bob_keys.secret, &mut rng
//! )?;
//!
//! // Alice decapsulates the shared secret
//! alice.client_confirm(server_send)?;
//!
//! // Both key exchange structs now have the shared secret
//! assert_eq!(alice.shared_secret, bob.shared_secret);
//! # Ok(()) }
//! ```
//!
//! #### Mutually Authenticated Key Exchange
//! Follows the same workflow except Bob requires Alice's public key
//!
//! ```
//! # use pqc_kyber::*;
//! # fn main() -> Result<(),KyberError> {
//! # let mut rng = rand::thread_rng();
//! let mut alice = Ake::new();
//! let mut bob = Ake::new();
//!
//! let alice_keys = keypair(&mut rng)?;
//! let bob_keys = keypair(&mut rng)?;
//!
//! let client_init = alice.client_init(&bob_keys.public, &mut rng)?;
//!
//! let server_send = bob.server_receive(
//!   client_init, &alice_keys.public, &bob_keys.secret, &mut rng
//! )?;
//!
//! alice.client_confirm(server_send, &alice_keys.secret)?;
//!
//! assert_eq!(alice.shared_secret, bob.shared_secret);
//! # Ok(()) }
//! ```
//!
//! ## Errors
//! The [KyberError](enum.KyberError.html) enum handles errors. It has two variants:
//!
//! * **InvalidInput** - One or more byte inputs to a function are incorrectly sized, or a key
//! failed the input checks of FIPS 203 section 7 (public key modulus check, secret key hash check).
//! A likely cause of a size mismatch is two parties using different security levels while trying
//! to negotiate a key exchange.
//!
//! * **RandomBytesGeneration** - The RNG failed to fill the random bytes needed for key generation or encapsulation.
//!
//! Decapsulating a ciphertext that was not made for the secret key is not an error: as
//! specified by FIPS 203, the result is a pseudorandom "implicit rejection" key that the sender
//! cannot know, so a protocol must confirm the shared secret.
//!
//! ## 90s mode
//!
//! Kyber round 3 defined a "90s" variant that used AES-256-CTR, SHA-256 and SHA-512
//! instead of SHAKE and SHA-3, for platforms with hardware acceleration of the older
//! primitives. FIPS 203 only allows the SHA-3 functions, so ML-KEM has no such variant and the
//! reference implementation deleted it. This crate keeps the `90s` feature as the round 3
//! primitives applied to the ML-KEM construction:
//!
//! * H = SHA-256, G = SHA-512, PRF and XOF = AES-256-CTR, exactly as in Kyber-90s.
//! * J, the implicit rejection function ML-KEM added, is SHA-512/256 of `z || ciphertext`.
//!   FIPS 203 picked SHAKE256 for J to make it a different function from H, and SHA-512/256 is
//!   the SHA-2 function that is distinct from both H and G without needing anything beyond the
//!   SHA-512 compression function the mode already uses.
//! * The round 3 KDF over `K || H(c)` is gone, the shared secret is taken from G as in ML-KEM.
//!
//! Its keys, ciphertexts and shared secrets are not interoperable with ML-KEM or with Kyber-90s.
//! The test vectors for it are generated by applying the same changes to the round 3 C
//! reference code, see `tests/KAT/readme.md`. Use it only if you control both ends.

#![cfg_attr(not(feature = "std"), no_std)]
#![allow(clippy::many_single_char_names)]

// Prevent usage of mutually exclusive features
#[cfg(all(feature = "kyber1024", feature = "kyber512"))]
compile_error!("Only one security level can be specified");

#[cfg(all(target_arch = "x86_64", feature = "avx2"))]
mod avx2;
#[cfg(all(target_arch = "x86_64", feature = "avx2"))]
use avx2::*;

#[cfg(any(not(target_arch = "x86_64"), not(feature = "avx2")))]
mod reference;
#[cfg(any(not(target_arch = "x86_64"), not(feature = "avx2")))]
use reference::*;

#[cfg(any(not(target_arch = "x86_64"), not(feature = "avx2")))]
#[cfg(feature = "hazmat")]
pub use reference::indcpa;

#[cfg(feature = "wasm")]
mod wasm;

mod api;
mod error;
mod kem;
mod kex;
mod params;
mod rng;
mod symmetric;

pub use api::*;
pub use error::KyberError;
pub use kex::*;
pub use params::{
    KYBER_90S, KYBER_CIPHERTEXTBYTES, KYBER_K, KYBER_PUBLICKEYBYTES, KYBER_SECRETKEYBYTES,
    KYBER_SSBYTES, KYBER_SYMBYTES,
};
pub use rand_core::{CryptoRng, RngCore};

// Feature hack to expose private functions for the Known Answer Tests
// and fuzzing. Will fail to compile if used outside `cargo test` or
// the fuzz binaries.
#[cfg(any(kyber_kat, fuzzing, feature = "benchmarking"))]
pub use kem::*;
