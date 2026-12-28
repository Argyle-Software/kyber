use pqc_kyber::*;
mod utils;
use utils::*;

#[test]
fn keypair_encap_decap() {
    let mut rng = rand::thread_rng();
    let keys = keypair(&mut rng).unwrap();
    let (ct, ss1) = encapsulate(&keys.public, &mut rng).unwrap();
    let ss2 = decapsulate(&ct, &keys.secret).unwrap();
    assert_eq!(ss1, ss2);
}

#[test]
fn keypair_encap_decap_invalid_ciphertext() {
    let mut rng = rand::thread_rng();
    let keys = keypair(&mut rng).unwrap();
    let (mut ct, ss) = encapsulate(&keys.public, &mut rng).unwrap();
    ct[..4].copy_from_slice(&[255u8; 4]);
    assert!(decapsulate(&ct, &keys.secret).unwrap() != ss);
}

#[test]
fn keypair_encap_pk_wrong_size() {
    let mut rng = rand::thread_rng();
    let pk: [u8; KYBER_PUBLICKEYBYTES + 3] = [1u8; KYBER_PUBLICKEYBYTES + 3];
    assert_eq!(encapsulate(&pk, &mut rng), Err(KyberError::InvalidInput));
}

#[test]
fn keypair_decap_ct_wrong_size() {
    let ct: [u8; KYBER_CIPHERTEXTBYTES + 3] = [1u8; KYBER_CIPHERTEXTBYTES + 3];
    let sk: [u8; KYBER_SECRETKEYBYTES] = [1u8; KYBER_SECRETKEYBYTES];
    assert_eq!(decapsulate(&ct, &sk), Err(KyberError::InvalidInput));
}

#[test]
fn keypair_decap_sk_wrong_size() {
    let ct: [u8; KYBER_CIPHERTEXTBYTES] = [1u8; KYBER_CIPHERTEXTBYTES];
    let sk: [u8; KYBER_SECRETKEYBYTES + 3] = [1u8; KYBER_SECRETKEYBYTES + 3];
    assert_eq!(decapsulate(&ct, &sk), Err(KyberError::InvalidInput));
}

#[test]
fn keypair_failed_randombytes() {
    let mut rng = FailingRng::default();
    assert_eq!(keypair(&mut rng), Err(KyberError::RandomBytesGeneration));
}

#[test]
fn keypair_encap_failed_randombytes() {
    let mut rng = rand::thread_rng();
    let keys = keypair(&mut rng).unwrap();
    let mut rng = FailingRng::default();
    assert_eq!(
        encapsulate(&keys.public, &mut rng),
        Err(KyberError::RandomBytesGeneration)
    );
}

#[test]
fn public_from_private() {
    let mut rng = rand::thread_rng();
    let keys = keypair(&mut rng).unwrap();
    let pk2 = public(&keys.secret);
    assert_eq!(pk2, keys.public);
}

#[test]
fn derive_is_deterministic() {
    let mut seed = [7u8; 64];
    let keys = derive(&seed).unwrap();
    assert_eq!(keys, derive(&seed).unwrap());
    assert_eq!(public(&keys.secret), keys.public);
    seed[63] ^= 1;
    assert_ne!(keys, derive(&seed).unwrap());
}

#[test]
fn derive_seed_wrong_size() {
    assert_eq!(derive(&[0u8; 63]), Err(KyberError::InvalidInput));
    assert_eq!(derive(&[0u8; 65]), Err(KyberError::InvalidInput));
}

// FIPS 203 section 7.2 modulus check: a public key with an encoded
// coefficient of q must be refused.
#[test]
fn encap_pk_coefficient_not_below_q() {
    let mut rng = rand::thread_rng();
    let keys = keypair(&mut rng).unwrap();
    let mut pk = keys.public;
    // first 12 bit coefficient, little endian: low byte then low nibble
    pk[0] = 0x01;
    pk[1] = (pk[1] & 0xf0) | 0x0d; // 0xd01 = 3329 = q
    assert_eq!(encapsulate(&pk, &mut rng), Err(KyberError::InvalidInput));
    assert!(encapsulate(&keys.public, &mut rng).is_ok());
}

// FIPS 203 section 7.3 hash check: a secret key whose stored hash of the
// public key does not match must be refused.
#[test]
fn decap_sk_hash_mismatch() {
    let mut rng = rand::thread_rng();
    let keys = keypair(&mut rng).unwrap();
    let (ct, _) = encapsulate(&keys.public, &mut rng).unwrap();
    let mut sk = keys.secret;
    sk[KYBER_SECRETKEYBYTES - 2 * KYBER_SYMBYTES] ^= 1;
    assert_eq!(decapsulate(&ct, &sk), Err(KyberError::InvalidInput));
    let mut sk = keys.secret;
    sk[KYBER_SECRETKEYBYTES - 2 * KYBER_SYMBYTES - 1] ^= 1; // last byte of the embedded pk
    assert_eq!(decapsulate(&ct, &sk), Err(KyberError::InvalidInput));
    assert!(decapsulate(&ct, &keys.secret).is_ok());
}
