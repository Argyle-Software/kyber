#![cfg(kyber_kat)]

//! Known Answer Tests against the vectors of the C reference implementation
//! (`tests/KAT/tvecs*`, see `tests/KAT/readme.md` for how to build them).
//!
//! The vector files only hold outputs. The randomness that produced them is
//! replayed here: the reference `test_vectors` program draws all of its
//! random bytes from SHAKE128 of the empty string, in this order per test:
//!
//! 1. 64 bytes `d || z` for key generation
//! 2. 32 bytes `m` for encapsulation
//! 3. a random ciphertext, decapsulated to exercise implicit rejection

mod load;

use load::*;
use pqc_kyber::*;
use sha3::digest::{ExtendableOutput, XofReader};
use sha3::Shake128;

struct Vector {
    kat: Kat,
    d: [u8; KYBER_SYMBYTES],
    z: [u8; KYBER_SYMBYTES],
    m: [u8; KYBER_SYMBYTES],
    random_ct: [u8; KYBER_CIPHERTEXTBYTES],
}

fn vectors() -> Vec<Vector> {
    let mut rng = Shake128::default().finalize_xof();
    build_kats()
        .into_iter()
        .map(|kat| {
            let mut v = Vector {
                kat,
                d: [0u8; KYBER_SYMBYTES],
                z: [0u8; KYBER_SYMBYTES],
                m: [0u8; KYBER_SYMBYTES],
                random_ct: [0u8; KYBER_CIPHERTEXTBYTES],
            };
            rng.read(&mut v.d);
            rng.read(&mut v.z);
            rng.read(&mut v.m);
            rng.read(&mut v.random_ct);
            v
        })
        .collect()
}

// Generate KAT keypairs from seeds.
#[test]
fn keypairs() {
    let mut _rng = rand::thread_rng(); // placeholder
    for (i, v) in vectors().iter().enumerate() {
        let mut pk = [0u8; KYBER_PUBLICKEYBYTES];
        let mut sk = [0u8; KYBER_SECRETKEYBYTES];
        crypto_kem_keypair(&mut pk, &mut sk, &mut _rng, Some((&v.d, &v.z))).unwrap();
        assert_eq!(&pk[..], &v.kat.pk[..], "Public key KAT mismatch #{}", i);
        assert_eq!(&sk[..], &v.kat.sk[..], "Secret key KAT mismatch #{}", i);
    }
}

// The public API seed form: derive(d || z) must give the same keys.
#[test]
fn derive_keypairs() {
    for (i, v) in vectors().iter().enumerate() {
        let mut seed = [0u8; 2 * KYBER_SYMBYTES];
        seed[..KYBER_SYMBYTES].copy_from_slice(&v.d);
        seed[KYBER_SYMBYTES..].copy_from_slice(&v.z);
        let keys = derive(&seed).unwrap();
        assert_eq!(
            &keys.public[..],
            &v.kat.pk[..],
            "derive public KAT mismatch #{}",
            i
        );
        assert_eq!(
            &keys.secret[..],
            &v.kat.sk[..],
            "derive secret KAT mismatch #{}",
            i
        );
    }
}

// Encapsulating KAT's using deterministic rand buffers
#[test]
fn encaps() {
    let mut _rng = rand::thread_rng(); // placeholder
    for (i, v) in vectors().iter().enumerate() {
        let mut ct = [0u8; KYBER_CIPHERTEXTBYTES];
        let mut ss = [0u8; KYBER_SSBYTES];
        crypto_kem_enc(&mut ct, &mut ss, &v.kat.pk, &mut _rng, Some(&v.m)).unwrap();
        assert_eq!(&ct[..], &v.kat.ct[..], "Ciphertext KAT mismatch #{}", i);
        assert_eq!(&ss[..], &v.kat.ss[..], "Shared secret KAT mismatch #{}", i);
    }
}

// Decapsulating KAT's
#[test]
fn decaps() {
    for (i, v) in vectors().iter().enumerate() {
        let ss = decapsulate(&v.kat.ct, &v.kat.sk).expect("KEM decapsulation failure");
        assert_eq!(
            &ss[..],
            &v.kat.ss_dec[..],
            "Decapsulated KAT mismatch #{}",
            i
        );
        assert_eq!(&v.kat.ss_dec, &v.kat.ss, "KAT file is inconsistent #{}", i);
    }
}

// Decapsulating random ciphertexts must give the implicit rejection key
// J(z || ct) of the reference implementation.
#[test]
fn decaps_implicit_rejection() {
    for (i, v) in vectors().iter().enumerate() {
        let ss = decapsulate(&v.random_ct, &v.kat.sk).expect("KEM decapsulation failure");
        assert_eq!(
            &ss[..],
            &v.kat.ss_rejected[..],
            "Implicit rejection KAT mismatch #{}",
            i
        );
        assert_ne!(&ss[..], &v.kat.ss[..]);
    }
}
