use crate::rng::randombytes;
use crate::{error::KyberError, indcpa::*, params::*, symmetric::*, verify::*};
use rand_core::{CryptoRng, RngCore};

// Layout of the decapsulation key, FIPS 203 algorithm 16 line 4:
// dk = dk_pke || ek || H(ek) || z
const SK_EK: usize = KYBER_INDCPA_SECRETKEYBYTES;
const SK_HEK: usize = KYBER_SECRETKEYBYTES - 2 * KYBER_SYMBYTES;
const SK_Z: usize = KYBER_SECRETKEYBYTES - KYBER_SYMBYTES;

/// ML-KEM.KeyGen (FIPS 203 algorithm 19)
///
/// Generates an encapsulation key `pk` and a decapsulation key `sk`.
/// The 64 bytes of randomness `(d, z)` come from `rng`, or from `seed`
/// when one is given (two 32 byte slices, used by [`derive`](crate::derive)
/// and the Known Answer Tests).
pub fn crypto_kem_keypair<R>(
    pk: &mut [u8],
    sk: &mut [u8],
    rng: &mut R,
    seed: Option<(&[u8], &[u8])>,
) -> Result<(), KyberError>
where
    R: RngCore + CryptoRng,
{
    let mut coins = [0u8; 2 * KYBER_SYMBYTES];
    match seed {
        Some((d, z)) => {
            coins[..KYBER_SYMBYTES].copy_from_slice(&d[..KYBER_SYMBYTES]);
            coins[KYBER_SYMBYTES..].copy_from_slice(&z[..KYBER_SYMBYTES]);
        }
        None => randombytes(&mut coins, 2 * KYBER_SYMBYTES, rng)?,
    }
    crypto_kem_keypair_derand(pk, sk, &coins);
    Ok(())
}

/// ML-KEM.KeyGen_internal(d, z) (FIPS 203 algorithm 16)
///
/// `coins` is the 64 byte seed `d || z`.
pub fn crypto_kem_keypair_derand(pk: &mut [u8], sk: &mut [u8], coins: &[u8]) {
    indcpa_keypair_derand(pk, sk, &coins[..KYBER_SYMBYTES]);
    sk[SK_EK..SK_HEK].copy_from_slice(&pk[..KYBER_PUBLICKEYBYTES]);
    hash_h(&mut sk[SK_HEK..SK_Z], pk, KYBER_PUBLICKEYBYTES);
    // Value z for pseudo-random output on reject
    sk[SK_Z..].copy_from_slice(&coins[KYBER_SYMBYTES..2 * KYBER_SYMBYTES]);
}

/// ML-KEM.Encaps (FIPS 203 algorithm 20)
///
/// Writes the ciphertext to `ct` and the shared secret to `ss`. The 32
/// random bytes `m` come from `rng`, or from `seed` when one is given.
/// The encapsulation key is checked first (FIPS 203 section 7.2).
pub fn crypto_kem_enc<R>(
    ct: &mut [u8],
    ss: &mut [u8],
    pk: &[u8],
    rng: &mut R,
    seed: Option<&[u8]>,
) -> Result<(), KyberError>
where
    R: RngCore + CryptoRng,
{
    let mut m = [0u8; KYBER_SYMBYTES];
    match seed {
        Some(s) => m.copy_from_slice(&s[..KYBER_SYMBYTES]),
        None => randombytes(&mut m, KYBER_SYMBYTES, rng)?,
    }
    crypto_kem_enc_derand(ct, ss, pk, &m)
}

/// ML-KEM.Encaps_internal(ek, m) (FIPS 203 algorithm 17)
///
/// Fails with `InvalidInput` if `pk` has the wrong length or does not
/// pass the modulus check of FIPS 203 section 7.2.
pub fn crypto_kem_enc_derand(
    ct: &mut [u8],
    ss: &mut [u8],
    pk: &[u8],
    coins: &[u8],
) -> Result<(), KyberError> {
    if pk.len() != KYBER_PUBLICKEYBYTES || !ek_modulus_check(pk) {
        return Err(KyberError::InvalidInput);
    }
    let mut buf = [0u8; 2 * KYBER_SYMBYTES];
    // Will contain key, coins
    let mut kr = [0u8; 2 * KYBER_SYMBYTES];

    buf[..KYBER_SYMBYTES].copy_from_slice(&coins[..KYBER_SYMBYTES]);

    // Multitarget countermeasure for coins + contributory KEM
    hash_h(&mut buf[KYBER_SYMBYTES..], pk, KYBER_PUBLICKEYBYTES);
    hash_g(&mut kr, &buf, 2 * KYBER_SYMBYTES);

    // coins are in kr[KYBER_SYMBYTES..]
    indcpa_enc(ct, &buf, pk, &kr[KYBER_SYMBYTES..]);

    ss[..KYBER_SSBYTES].copy_from_slice(&kr[..KYBER_SSBYTES]);
    Ok(())
}

/// ML-KEM.Decaps (FIPS 203 algorithm 21)
///
/// Writes the shared secret to `ss`. If the ciphertext was not produced
/// for `sk`, `ss` is the implicit rejection key `J(z || ct)`, which is
/// indistinguishable from a real shared secret for anyone without `z`.
///
/// Fails with `InvalidInput` if `ct` or `sk` have the wrong length or
/// `sk` does not pass the hash check of FIPS 203 section 7.3.
pub fn crypto_kem_dec(ss: &mut [u8], ct: &[u8], sk: &[u8]) -> Result<(), KyberError> {
    if ct.len() != KYBER_CIPHERTEXTBYTES || sk.len() != KYBER_SECRETKEYBYTES || !dk_hash_check(sk) {
        return Err(KyberError::InvalidInput);
    }
    let mut buf = [0u8; 2 * KYBER_SYMBYTES];
    // Will contain key, coins
    let mut kr = [0u8; 2 * KYBER_SYMBYTES];
    let mut cmp = [0u8; KYBER_CIPHERTEXTBYTES];
    let pk = &sk[SK_EK..SK_HEK];

    indcpa_dec(&mut buf, ct, sk);

    // Multitarget countermeasure for coins + contributory KEM
    buf[KYBER_SYMBYTES..].copy_from_slice(&sk[SK_HEK..SK_Z]);
    hash_g(&mut kr, &buf, 2 * KYBER_SYMBYTES);

    // coins are in kr[KYBER_SYMBYTES..]
    indcpa_enc(&mut cmp, &buf, pk, &kr[KYBER_SYMBYTES..]);
    let fail = verify(ct, &cmp, KYBER_CIPHERTEXTBYTES);

    // Compute rejection key
    rkprf(ss, &sk[SK_Z..], ct);

    // Copy true key to return buffer if fail is false
    cmov(ss, &kr, KYBER_SSBYTES, fail ^ 1);
    Ok(())
}

/// Encapsulation key modulus check, FIPS 203 section 7.2.
///
/// `ByteEncode12(ByteDecode12(ek[0..384k])) == ek[0..384k]`, which holds
/// exactly when every 12 bit coefficient is in `[0, q)`. The key is public,
/// so this needs no constant time treatment.
fn ek_modulus_check(pk: &[u8]) -> bool {
    let mut ok = true;
    for c in pk[..KYBER_POLYVECBYTES].chunks_exact(3) {
        let t0 = c[0] as u16 | ((c[1] as u16 & 0x0f) << 8);
        let t1 = (c[1] as u16 >> 4) | ((c[2] as u16) << 4);
        ok &= t0 < KYBER_Q as u16 && t1 < KYBER_Q as u16;
    }
    ok
}

/// Decapsulation key hash check, FIPS 203 section 7.3.
///
/// `H(dk[384k..768k+32]) == dk[768k+32..768k+64]`, i.e. the stored hash of
/// the encapsulation key must match the encapsulation key.
fn dk_hash_check(sk: &[u8]) -> bool {
    let mut h = [0u8; KYBER_SYMBYTES];
    hash_h(&mut h, &sk[SK_EK..SK_HEK], KYBER_PUBLICKEYBYTES);
    verify(&h, &sk[SK_HEK..SK_Z], KYBER_SYMBYTES) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keypair() -> ([u8; KYBER_PUBLICKEYBYTES], [u8; KYBER_SECRETKEYBYTES]) {
        let mut rng = rand::thread_rng();
        let mut pk = [0u8; KYBER_PUBLICKEYBYTES];
        let mut sk = [0u8; KYBER_SECRETKEYBYTES];
        crypto_kem_keypair(&mut pk, &mut sk, &mut rng, None).unwrap();
        (pk, sk)
    }

    // cmov must copy every byte when b == 1 and none when b == 0, for
    // lengths on both sides of the 32 byte vector width.
    #[test]
    fn cmov_copies_only_when_set() {
        for len in [0usize, 1, 31, 32, 33, 64, 95] {
            let mut x = [0u8; 96];
            let mut orig = [0u8; 96];
            for i in 0..96 {
                x[i] = i as u8 ^ 0xA5;
                orig[i] = (i as u8).wrapping_mul(7);
            }

            let mut r = orig;
            cmov(&mut r, &x, len, 0);
            assert_eq!(r, orig, "cmov modified r with b = 0, len = {}", len);

            let mut r = orig;
            cmov(&mut r, &x, len, 1);
            assert_eq!(
                &r[..len],
                &x[..len],
                "cmov skipped bytes with b = 1, len = {}",
                len
            );
            assert_eq!(&r[len..], &orig[len..], "cmov wrote past len = {}", len);
        }
    }

    // Regression test for RUSTSEC-2026-0290. Decapsulating an invalid
    // ciphertext must return the implicit rejection key J(z || c), which
    // is independent of the decrypted plaintext.
    #[test]
    fn decaps_invalid_ciphertext_uses_implicit_rejection() {
        let mut rng = rand::thread_rng();
        let (pk, sk) = keypair();
        let mut ct = [0u8; KYBER_CIPHERTEXTBYTES];
        let mut ss = [0u8; KYBER_SSBYTES];
        crypto_kem_enc(&mut ct, &mut ss, &pk, &mut rng, None).unwrap();

        for flip in [0usize, KYBER_CIPHERTEXTBYTES / 2, KYBER_CIPHERTEXTBYTES - 1] {
            let mut bad_ct = ct;
            bad_ct[flip] ^= 1;

            let mut expected = [0u8; KYBER_SSBYTES];
            rkprf(&mut expected, &sk[SK_Z..], &bad_ct);

            let mut got = [0u8; KYBER_SSBYTES];
            crypto_kem_dec(&mut got, &bad_ct, &sk).unwrap();
            assert_eq!(got, expected, "implicit rejection not applied");
            assert_ne!(got, ss);
        }
    }

    // The seed (d, z) must land in the key exactly as FIPS 203 lays it out.
    #[test]
    fn keypair_derand_layout() {
        let mut coins = [0u8; 2 * KYBER_SYMBYTES];
        for (i, c) in coins.iter_mut().enumerate() {
            *c = i as u8;
        }
        let mut pk = [0u8; KYBER_PUBLICKEYBYTES];
        let mut sk = [0u8; KYBER_SECRETKEYBYTES];
        crypto_kem_keypair_derand(&mut pk, &mut sk, &coins);

        assert_eq!(&sk[SK_EK..SK_HEK], &pk[..]);
        let mut h = [0u8; KYBER_SYMBYTES];
        hash_h(&mut h, &pk, KYBER_PUBLICKEYBYTES);
        assert_eq!(&sk[SK_HEK..SK_Z], &h[..]);
        assert_eq!(&sk[SK_Z..], &coins[KYBER_SYMBYTES..]);
        assert!(dk_hash_check(&sk));
        assert!(ek_modulus_check(&pk));
    }

    // FIPS 203 section 7.2: a coefficient of q or more in the encoded
    // public key must be rejected before encapsulation.
    #[test]
    fn encaps_rejects_coefficient_out_of_range() {
        let mut rng = rand::thread_rng();
        let (pk, _) = keypair();
        let mut ct = [0u8; KYBER_CIPHERTEXTBYTES];
        let mut ss = [0u8; KYBER_SSBYTES];

        for coeff in [0usize, 1, KYBER_K * KYBER_N - 2, KYBER_K * KYBER_N - 1] {
            let mut bad_pk = pk;
            // 12 bit little-endian coefficients, two per three bytes
            let byte = coeff / 2 * 3;
            if coeff % 2 == 0 {
                bad_pk[byte] = (KYBER_Q & 0xff) as u8;
                bad_pk[byte + 1] = (bad_pk[byte + 1] & 0xf0) | ((KYBER_Q >> 8) as u8);
            } else {
                bad_pk[byte + 1] = (bad_pk[byte + 1] & 0x0f) | (((KYBER_Q & 0x0f) as u8) << 4);
                bad_pk[byte + 2] = (KYBER_Q >> 4) as u8;
            }
            assert!(!ek_modulus_check(&bad_pk), "coefficient {}", coeff);
            assert_eq!(
                crypto_kem_enc(&mut ct, &mut ss, &bad_pk, &mut rng, None),
                Err(KyberError::InvalidInput)
            );
        }
        assert!(crypto_kem_enc(&mut ct, &mut ss, &pk, &mut rng, None).is_ok());
    }

    // FIPS 203 section 7.3: a decapsulation key whose stored H(ek) does
    // not match its ek must be rejected.
    #[test]
    fn decaps_rejects_wrong_hash() {
        let mut rng = rand::thread_rng();
        let (pk, sk) = keypair();
        let mut ct = [0u8; KYBER_CIPHERTEXTBYTES];
        let mut ss = [0u8; KYBER_SSBYTES];
        crypto_kem_enc(&mut ct, &mut ss, &pk, &mut rng, None).unwrap();

        for flip in [SK_EK, SK_HEK, SK_Z - 1] {
            let mut bad_sk = sk;
            bad_sk[flip] ^= 1;
            assert_eq!(
                crypto_kem_dec(&mut ss, &ct, &bad_sk),
                Err(KyberError::InvalidInput),
                "byte {}",
                flip
            );
        }
        // Changing z or the PKE key is not detectable by the hash check
        let mut other_sk = sk;
        other_sk[0] ^= 1;
        other_sk[SK_Z] ^= 1;
        assert!(crypto_kem_dec(&mut ss, &ct, &other_sk).is_ok());
    }
}
