

<p align="center">
  <img src="./kyber.png"/>
</p>


# Kyber
[![Build Status](https://github.com/Argyle-Software/kyber/actions/workflows/kat.yml/badge.svg)](https://github.com/Argyle-Software/kyber/actions)
[![Crates](https://img.shields.io/crates/v/pqc-kyber)](https://crates.io/crates/pqc-kyber)
[![NPM](https://img.shields.io/npm/v/pqc-kyber?color=yellow)](https://www.npmjs.com/package/pqc-kyber)
[![License](https://img.shields.io/crates/l/pqc_kyber)](https://github.com/Argyle-Software/kyber/blob/master/LICENSE-MIT)
[![dependency status](https://deps.rs/crate/pqc_kyber/latest/status.svg)](https://deps.rs/crate/pqc_kyber)

A rust implementation of ML-KEM, the post-quantum key encapsulation mechanism standardised by NIST as [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) and formerly known as Kyber. It follows the [C reference implementation](https://github.com/pq-crystals/kyber/tree/standard) and is tested against its vectors.

This library:
* Is no_std compatible and needs no allocator, suitable for embedded devices. 
* Reference files contain no unsafe code and are written in pure rust.
* On x86_64 platforms offers an avx2 optimized version, which includes assembly from the C reference repo. 
* Compiles to WASM using wasm-bindgen and has a ready-to-use binary published on NPM.


See the [**features**](#features) section for different options regarding security levels and modes of operation. The default security setting is kyber768 (ML-KEM-768).

Version 0.8 implements the final FIPS 203 standard. Its keys, ciphertexts and shared secrets are not interoperable with the Kyber round 3 scheme of earlier versions, see the [changelog](./CHANGELOG.md).

It is recommended to use ML-KEM in a hybrid system alongside a traditional key exchange algorithm such as X25519. 

Please also read the [**security considerations**](#security-considerations) before use.

**Minimum Supported Rust Version: 1.56.0**

---

## Installation

```shell
cargo add pqc_kyber
```

## Usage 

```rust
use pqc_kyber::*;
```

For optimisations on x86 platforms enable the `avx2` feature and the following RUSTFLAGS:

```shell
export RUSTFLAGS="-C target-feature=+aes,+avx2,+sse2,+sse4.1,+bmi2,+popcnt"
```

---

### Key Encapsulation

```rust
// Generate Keypair
let keys_bob = keypair(&mut rng)?;

// Alice encapsulates a shared secret using Bob's public key
let (ciphertext, shared_secret_alice) = encapsulate(&keys_bob.public, &mut rng)?;

// Bob decapsulates a shared secret using the ciphertext sent by Alice 
let shared_secret_bob = decapsulate(&ciphertext, &keys_bob.secret)?;

assert_eq!(shared_secret_alice, shared_secret_bob);
```

Keys can also be expanded from a 64 byte seed `d || z`, the seed form of the decapsulation key from FIPS 203 section 3.3:

```rust
let keys = derive(&seed)?;
```

---

### Unilaterally Authenticated Key Exchange

The key exchanges below come from the Kyber round 3 reference code and are not part of FIPS 203.

```rust
let mut rng = rand::thread_rng();

// Initialize the key exchange structs
let mut alice = Uake::new();
let mut bob = Uake::new();

// Generate Bob's Keypair
let bob_keys = keypair(&mut rng)?;

// Alice initiates key exchange
let client_init = alice.client_init(&bob_keys.public, &mut rng)?;

// Bob authenticates and responds
let server_response = bob.server_receive(
  client_init, &bob_keys.secret, &mut rng
)?;

// Alice decapsulates the shared secret
alice.client_confirm(server_response)?;

// Both key exchange structs now have the same shared secret
assert_eq!(alice.shared_secret, bob.shared_secret);
```

---

### Mutually Authenticated Key Exchange
Follows the same workflow except Bob requires Alice's public keys:

```rust
let mut alice = Ake::new();
let mut bob = Ake::new();

let alice_keys = keypair(&mut rng)?;
let bob_keys = keypair(&mut rng)?;

let client_init = alice.client_init(&bob_keys.public, &mut rng)?;

let server_response = bob.server_receive(
  client_init, &alice_keys.public, &bob_keys.secret, &mut rng
)?;

alice.client_confirm(server_response, &alice_keys.secret)?;

assert_eq!(alice.shared_secret, bob.shared_secret);
```

---

## Errors
The KyberError enum has two variants:

* **InvalidInput** - One or more inputs to a function are incorrectly sized, or a key failed the input checks of FIPS 203 section 7: a public key with an encoded coefficient not below q, or a secret key whose stored hash of the public key does not match. A possible cause of a size mismatch is two parties using different security levels while trying to negotiate a key exchange.

* **RandomBytesGeneration** - Error trying to fill random bytes (i.e external (hardware) RNG modules can fail).

Decapsulating a ciphertext that was not made for the secret key is not an error. As specified by FIPS 203 the result is a pseudorandom "implicit rejection" key the sender cannot know, so protocols must confirm the shared secret.

---

## Features

If no security level is specified then kyber768 is used by default as recommended by the authors. It is roughly equivalent to AES-192.  Apart from the two security levels, all other features can be combined as needed. For example:

```toml
[dependencies]
pqc_kyber = {version = "0.8.0", features = ["kyber512", "90s", "avx2"]}
```


| Feature   | Description |
|-----------|------------|
| std | Enable the standard library |
| kyber512  | Enables ML-KEM-512, with a security level roughly equivalent to AES-128.|
| kyber1024 | Enables ML-KEM-1024, with a security level roughly equivalent to AES-256.  A compile-time error is raised if more than one security level is specified.|
| 90s | Uses AES256 in counter mode and SHA2 as a replacement for SHAKE and SHA-3. This can provide hardware speedups in some cases. Not ML-KEM, see [90s mode](#90s-mode).|
| 90s-fixslice | Uses a fixslice implementation of AES256 by RustCrypto, this provides greater side-channel attack resistance, especially on embedded platforms |
| avx2 | On x86_64 platforms enable the optimized version. This flag is will cause a compile error on other architectures. |
| wasm | For compiling to WASM targets|
| nasm | Uses Netwide Assembler avx2 code instead of GAS for portability. Requires a nasm compiler: https://www.nasm.us/ | 
| zeroize | This will zero out the key exchange structs on drop using the [zeroize](https://docs.rs/zeroize/latest/zeroize/) crate |
| benchmarking |  Enables the criterion benchmarking suite |

### 90s mode

Kyber round 3 defined a "90s" variant using AES-256-CTR, SHA-256 and SHA-512 instead of SHAKE and SHA-3, for platforms with hardware acceleration of the older primitives. FIPS 203 only allows the SHA-3 functions, so ML-KEM has no such variant and the reference implementation deleted it. The `90s` feature of this crate is kept as the round 3 primitives applied to the ML-KEM construction:

* H = SHA-256, G = SHA-512, PRF and XOF = AES-256-CTR, exactly as in Kyber-90s.
* J, the implicit rejection function ML-KEM added, is SHA-512/256 of `z || ciphertext`. FIPS 203 chose SHAKE256 for J to make it a different function from H; SHA-512/256 is the SHA-2 function distinct from both H and G that needs nothing beyond the SHA-512 compression function the mode already uses.
* The round 3 KDF over `K || H(c)` is gone, the shared secret is taken from G as in ML-KEM.

Its keys, ciphertexts and shared secrets are not interoperable with ML-KEM or with Kyber-90s. The test vectors for it are generated by applying the same changes to the round 3 C reference code, see the [KAT readme](./tests/KAT/readme.md). Use it only if you control both ends.

---

## Testing

The [run_all_tests](tests/run_all_tests.sh) script will traverse all possible codepaths by running a matrix of the security levels, variants and crate features.

Known Answer Tests check against the vectors of the C reference implementation, enable `kyber_kat` in `RUSTFLAGS` to use them. 
Using this outside of `cargo test` will result in a compile-time error. 
The test vector files are quite large, you will need to build them yourself from the C reference code. 
There's a helper script to do this [here](./tests/KAT/build_kats.sh). 

```bash
# This example runs the basic tests for kyber768
cargo test

# This runs the KATs for kyber512 in 90's mode
RUSTFLAGS='--cfg kyber_kat' cargo test --features "kyber512 90s"
```

See the [testing readme](./tests/readme.md) for more comprehensive info.

---

## Benchmarking

Uses criterion for benchmarking. If you have GNUPlot installed it will generate statistical graphs in `./target/criterion/`.

You will need to enable the `benchmarking` feature.

See the [benchmarking readme](./benches/readme.md) for information on correct usage.

---

## Fuzzing

The fuzzing suite uses honggfuzz, installation and instructions are on the [fuzzing](./fuzz/readme.md) page. 

---

## WebAssembly

This library has been compiled into web assembly and published as a npm package. Usage instructions are here:

https://www.npmjs.com/package/pqc-kyber

Which is also located here in the [wasm readme](./pkg/readme.md)

To install:

```shell
npm i pqc-kyber
```

To compile the wasm files yourself you need to enable the `wasm` feature.

For example, using [wasm-pack](https://rustwasm.github.io/wasm-pack/installer/):

```shell
wasm-pack build -- --features wasm
```

Which will export the wasm, javascript and  typescript files into [./pkg/](./pkg/readme.md). 

To compile a different variant into a separate folder: 
```shell
wasm-pack build --out-dir pkg_kyber512/ -- --features "wasm kyber512" 
```

There is also a basic html demo in the [www](./www/readme.md) folder.
 
From the www folder run: 

```shell
npm run start
```

---

## Security Considerations 

While much care has been taken porting from the C reference codebase, this library has not undergone any third-party security auditing nor can any guarantees be made about the potential for underlying vulnerabilities in LWE cryptography or potential side-channel attacks arising from this implementation.

ML-KEM is relatively new, it is advised to use it in a hybrid key exchange system alongside a traditional algorithm like X25519 rather than by itself. 

For further reading the IETF have a draft construction for hybrid key exchange in TLS 1.3:

https://www.ietf.org/archive/id/draft-ietf-tls-hybrid-design-04.html

You can also see how such a system is implemented [here](https://github.com/openssh/openssh-portable/blob/a2188579032cf080213a78255373263466cb90cc/kexsntrup761x25519.c) in C by OpenSSH

Please use at your own risk.

---

## About

ML-KEM is an IND-CCA2-secure key encapsulation mechanism (KEM), whose security is based on the hardness of solving the learning-with-errors (LWE) problem over module lattices. It was submitted to the [NIST post-quantum cryptography project](https://csrc.nist.gov/Projects/Post-Quantum-Cryptography) as CRYSTALS-Kyber and standardised, with changes, as [FIPS 203](https://doi.org/10.6028/NIST.FIPS.203) in August 2024.

The official website: https://pq-crystals.org/kyber/

Authors of the Kyber Algorithm: 

* Roberto Avanzi, ARM Limited (DE)
* Joppe Bos, NXP Semiconductors (BE)
* Léo Ducas, CWI Amsterdam (NL)
* Eike Kiltz, Ruhr University Bochum (DE)
* Tancrède Lepoint, SRI International (US)
* Vadim Lyubashevsky, IBM Research Zurich (CH)
* John M. Schanck, University of Waterloo (CA)
* Peter Schwabe, Radboud University (NL)
* Gregor Seiler, IBM Research Zurich (CH)
* Damien Stehle, ENS Lyon (FR)

---

### Contributing 

Contributions welcome. For pull requests create a feature fork and submit it to the development branch. More information is available on the [contributing page](./contributing.md)

---

### Alternatives

The PQClean project has rust bindings for their Kyber C codebase:

https://github.com/rustpq/pqcrypto

