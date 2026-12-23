use crate::rng::randombytes;
use crate::{error::KyberError, indcpa::*, params::*, symmetric::*, verify::*};
use rand_core::{CryptoRng, RngCore};

/// Name:  crypto_kem_keypair
///
/// Description: Generates public and private key
///  for CCA-secure Kyber key encapsulation mechanism
///
/// Arguments:   - [u8] pk: output public key (an already allocated array of CRYPTO_PUBLICKEYBYTES bytes)
///  - [u8] sk: output private key (an already allocated array of CRYPTO_SECRETKEYBYTES bytes)
pub fn crypto_kem_keypair<R>(
    pk: &mut [u8],
    sk: &mut [u8],
    _rng: &mut R,
    _seed: Option<(&[u8], &[u8])>,
) -> Result<(), KyberError>
where
    R: RngCore + CryptoRng,
{
    const PK_START: usize = KYBER_SECRETKEYBYTES - (2 * KYBER_SYMBYTES);
    const SK_START: usize = KYBER_SECRETKEYBYTES - KYBER_SYMBYTES;
    const END: usize = KYBER_INDCPA_PUBLICKEYBYTES + KYBER_INDCPA_SECRETKEYBYTES;

    indcpa_keypair(pk, sk, _seed, _rng)?;

    sk[KYBER_INDCPA_SECRETKEYBYTES..END].copy_from_slice(&pk[..KYBER_INDCPA_PUBLICKEYBYTES]);
    hash_h(&mut sk[PK_START..], pk, KYBER_PUBLICKEYBYTES);

    if let Some(s) = _seed {
        sk[SK_START..].copy_from_slice(&s.1)
    } else {
        randombytes(&mut sk[SK_START..], KYBER_SYMBYTES, _rng)?;
    }
    Ok(())
}

/// Name:  crypto_kem_enc
///
/// Description: Generates cipher text and shared
///  secret for given public key
///
/// Arguments:   - [u8] ct:   output cipher text (an already allocated array of CRYPTO_CIPHERTEXTBYTES bytes)
///  - [u8] ss:   output shared secret (an already allocated array of CRYPTO_BYTES bytes)
///  - const [u8] pk: input public key (an already allocated array of CRYPTO_PUBLICKEYBYTES bytes)
pub fn crypto_kem_enc<R>(
    ct: &mut [u8],
    ss: &mut [u8],
    pk: &[u8],
    _rng: &mut R,
    _seed: Option<&[u8]>,
) -> Result<(), KyberError>
where
    R: RngCore + CryptoRng,
{
    let mut kr = [0u8; 2 * KYBER_SYMBYTES];
    let mut buf = [0u8; 2 * KYBER_SYMBYTES];
    let mut randbuf = [0u8; 2 * KYBER_SYMBYTES];

    // Deterministic randbuf for KAT's
    if let Some(s) = _seed {
        randbuf[..KYBER_SYMBYTES].copy_from_slice(&s);
    } else {
        randombytes(&mut randbuf, KYBER_SYMBYTES, _rng)?;
    }

    // Don't release system RNG output
    hash_h(&mut buf, &randbuf, KYBER_SYMBYTES);

    // Multitarget countermeasure for coins + contributory KEM
    hash_h(&mut buf[KYBER_SYMBYTES..], pk, KYBER_PUBLICKEYBYTES);
    hash_g(&mut kr, &buf, 2 * KYBER_SYMBYTES);

    // coins are in kr[KYBER_SYMBYTES..]
    indcpa_enc(ct, &buf, pk, &kr[KYBER_SYMBYTES..]);

    // overwrite coins in kr with H(c)
    hash_h(&mut kr[KYBER_SYMBYTES..], ct, KYBER_CIPHERTEXTBYTES);

    // hash concatenation of pre-k and H(c) to k
    kdf(ss, &kr, 2 * KYBER_SYMBYTES);
    Ok(())
}

/// Name:  crypto_kem_dec
///
/// Description: Generates shared secret for given
///  cipher text and private key
///
/// Arguments:   - [u8] ss:   output shared secret (an already allocated array of CRYPTO_BYTES bytes)
///  - const [u8] ct: input cipher text (an already allocated array of CRYPTO_CIPHERTEXTBYTES bytes)
///  - const [u8] sk: input private key (an already allocated array of CRYPTO_SECRETKEYBYTES bytes)
///
/// On failure, ss will contain a pseudo-random value.
pub fn crypto_kem_dec(ss: &mut [u8], ct: &[u8], sk: &[u8]) -> () {
    let mut buf = [0u8; 2 * KYBER_SYMBYTES];
    let mut kr = [0u8; 2 * KYBER_SYMBYTES];
    let mut cmp = [0u8; KYBER_CIPHERTEXTBYTES];
    let mut pk = [0u8; KYBER_INDCPA_PUBLICKEYBYTES];

    pk.copy_from_slice(&sk[KYBER_INDCPA_SECRETKEYBYTES..][..KYBER_INDCPA_PUBLICKEYBYTES]);

    indcpa_dec(&mut buf, ct, sk);

    // Multitarget countermeasure for coins + contributory KEM
    const START: usize = KYBER_SECRETKEYBYTES - 2 * KYBER_SYMBYTES;
    const END: usize = KYBER_SECRETKEYBYTES - KYBER_SYMBYTES;
    buf[KYBER_SYMBYTES..].copy_from_slice(&sk[START..END]);
    hash_g(&mut kr, &buf, 2 * KYBER_SYMBYTES);

    // coins are in kr[KYBER_SYMBYTES..]
    indcpa_enc(&mut cmp, &buf, &pk, &kr[KYBER_SYMBYTES..]);
    let fail = verify(ct, &cmp, KYBER_CIPHERTEXTBYTES);
    // overwrite coins in kr with H(c)
    hash_h(&mut kr[KYBER_SYMBYTES..], ct, KYBER_CIPHERTEXTBYTES);
    // Overwrite pre-k with z on re-encryption failure
    cmov(&mut kr, &sk[END..], KYBER_SYMBYTES, fail);
    // hash concatenation of pre-k and H(c) to k
    kdf(ss, &kr, 2 * KYBER_SYMBYTES);
}

#[cfg(test)]
mod tests {
    use super::*;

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
    // ciphertext must return the implicit rejection key KDF(z || H(c)),
    // which is independent of the decrypted plaintext.
    #[test]
    fn decaps_invalid_ciphertext_uses_implicit_rejection() {
        let mut rng = rand::thread_rng();
        let mut pk = [0u8; KYBER_PUBLICKEYBYTES];
        let mut sk = [0u8; KYBER_SECRETKEYBYTES];
        let mut ct = [0u8; KYBER_CIPHERTEXTBYTES];
        let mut ss = [0u8; KYBER_SSBYTES];
        crypto_kem_keypair(&mut pk, &mut sk, &mut rng, None).unwrap();
        crypto_kem_enc(&mut ct, &mut ss, &pk, &mut rng, None).unwrap();

        for flip in [0usize, KYBER_CIPHERTEXTBYTES / 2, KYBER_CIPHERTEXTBYTES - 1] {
            let mut bad_ct = ct;
            bad_ct[flip] ^= 1;

            let mut expected = [0u8; KYBER_SSBYTES];
            let mut z_hc = [0u8; 2 * KYBER_SYMBYTES];
            z_hc[..KYBER_SYMBYTES].copy_from_slice(&sk[KYBER_SECRETKEYBYTES - KYBER_SYMBYTES..]);
            hash_h(&mut z_hc[KYBER_SYMBYTES..], &bad_ct, KYBER_CIPHERTEXTBYTES);
            kdf(&mut expected, &z_hc, 2 * KYBER_SYMBYTES);

            let mut got = [0u8; KYBER_SSBYTES];
            crypto_kem_dec(&mut got, &bad_ct, &sk);
            assert_eq!(got, expected, "implicit rejection not applied");
            assert_ne!(got, ss);
        }
    }
}
