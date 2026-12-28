## 0.8.0 - unreleased
### ML-KEM (FIPS 203)
Keys, ciphertexts and shared secrets change: this release implements the final
ML-KEM standard, following the `standard` branch of the pq-crystals reference
implementation, and is not interoperable with 0.7.x (Kyber round 3).

 - Key generation hashes `d || k` so that a seed expands to unrelated keys at different security levels
 - Encapsulation uses the random `m` directly instead of `H(m)`
 - The shared secret is the first half of `G(m || H(pk))`, the final KDF over `K || H(c)` is gone
 - Implicit rejection returns `J(z || c) = SHAKE256(z || c)` instead of `KDF(z || H(c))`
 - `encapsulate` performs the FIPS 203 section 7.2 modulus check on the public key
 - `decapsulate` performs the FIPS 203 section 7.3 hash check on the secret key
 - `derive` expands the 64 byte seed `d || z` exactly as ML-KEM.KeyGen_internal, so seeds are portable
 - `crypto_kem_dec` (KAT/fuzz/bench builds) returns a `Result`; `crypto_kem_keypair_derand` and `crypto_kem_enc_derand` added
 - `hazmat`: `indcpa_keypair` is now `indcpa_keypair_derand(pk, sk, d)`
 - Removed the unused `KyberError::Decapsulation` variant
 - Known Answer Tests use the reference implementation's vectors unchanged, and
   now also check seed derivation, ciphertexts and the implicit rejection key

### 90s mode
ML-KEM has no 90s variant. The `90s` feature keeps the Kyber-90s primitives on
the ML-KEM construction, with `J = SHA-512/256(z || c)`. See the crate docs for
the reasoning. Its test vectors come from the round 3 C reference with
`tests/KAT/mlkem-90s.patch` applied, which is checked to reproduce the ML-KEM
vectors when built without the 90s flag.

### Security
 - AVX2 `cmov` skipped the implicit rejection on invalid ciphertexts (RUSTSEC-2026-0290)
 - KyberSlash: division free compression and message decoding (RUSTSEC-2023-0079), correct for unreduced input
 - `poly_frommsg` no longer lets the compiler branch on message bits

### Fixed
 - Test script skipped the avx2 and nasm builds
 - KAT build script pinned to specific reference commits

## 0.7.1 - 2023-8-23
### Cosmetic
 - Enforce cargo fmt
 - Modify: Doc comments on functions for better DX
 - Remove: Redundant comments
 - Cleanup: function visibility

## 0.7.0 - 2023-8-15
 - Handle RNG failure on embedded platforms
 - Deterministic keypair derivation
 - Public to private key conversion
 - Implicit rejection used in decapsulation
 - Bump dependencies
 
## 0.6.0 - 2023-4-18

### Security
- Rejection sampling (thanks Bas Westerbaan @Cloudflare)

### Changed
- KYBER_N/8 constant definition

### Fixed
- frommont function incorrectly named

### Removed
 - Unnecessary copy in decapsulation function

## 0.5.0 - 2023-3-16

### Added
 - `90s-fixslice` feature, using RustCrypto's AES implementation
 - More key exchange testing (thanks Francesco Medina)
 - Examples

### Changed
- Bumped dependencies

### Fixed
- Documentation

### Removed
 - Unnecessary sha2 default dependencies

## 0.4.0 - 2023-1-18

### Added
- Hazmat feature flag to expose Kyber primitives
- NASM assembly code for better portability
- CI runners for macOS and Windows
- CI runners on tier 2 targets
- Big endian testing
- Error implementation

### Changed
- Bumped dependencies
- Zeroise feature to Zeroize, no more British English in features 

### Fixed
- Documentation
- Various CI issues
