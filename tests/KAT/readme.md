# Known Answer Tests

The test vectors need to be generated locally, they are ~600MB in total. Running [build_kats.sh](./build_kats.sh) automates the process described below. It results in 6 files of 10000 tests each in this folder:

* `tvecs512`, `tvecs768`, `tvecs1024`: ML-KEM-512/768/1024 as specified in FIPS 203
* `tvecs512-90s`, `tvecs768-90s`, `tvecs1024-90s`: the `90s` feature of this crate

`SHA256SUMS_ORIG` contains the digests this library was tested against, the script checks the freshly built files against it.

The tests are run with:

```bash
RUSTFLAGS='--cfg kyber_kat' cargo test --features "kyber512 90s"
```

## Vector format

The vectors are the output of the `test_vectors` program of the C reference implementation, six lines per test:

```
Public Key: <hex>
Secret Key: <hex>
Ciphertext: <hex>
Shared Secret B: <hex>                 # from encapsulation
Shared Secret A: <hex>                 # from decapsulating the ciphertext
Pseudorandom shared Secret A: <hex>    # from decapsulating a random ciphertext
```

The randomness is not in the file. The program draws all of its random bytes from SHAKE128 of the empty string, and [kat.rs](../kat.rs) replays that stream: per test 64 bytes `d || z` for key generation, 32 bytes `m` for encapsulation, then one ciphertext's worth of random bytes for the implicit rejection test.

## ML-KEM vectors

Straight from the [`standard` branch](https://github.com/pq-crystals/kyber/tree/standard) of the reference implementation, pinned to commit `d5b791c0`:

```bash
git clone https://github.com/pq-crystals/kyber.git
git -C kyber checkout d5b791c0c601b543233daccbae2845c6197a9e77
make -C kyber/ref test/test_vectors512 test/test_vectors768 test/test_vectors1024
for k in 512 768 1024; do kyber/ref/test/test_vectors$k > tvecs$k; done
```

## 90s vectors

FIPS 203 only has the SHA-3 based primitives and the reference implementation deleted the 90s variant (commit `24f2e9c`, 2023-05-06) before the standard was final, so there is nothing upstream to test the `90s` feature against. The vectors are instead produced from the last round 3 commit that still has the 90s code, `518de241`, with [mlkem-90s.patch](./mlkem-90s.patch) applied. The patch ports the ML-KEM changes to that tree:

* `kem.c`: the ML-KEM key generation, encapsulation and decapsulation, copied from the `standard` branch. The randomness `m` is used directly, the shared secret is the first half of `G(m || H(pk))`, and decapsulation returns `J(z || c)` on failure instead of `KDF(z || H(c))`.
* `indcpa.c`: `G(d || k)` in key generation, the module rank `k` is appended to the seed.
* `symmetric.h`, `symmetric-shake.c`: `J = SHAKE256(z || c)` as in the `standard` branch.
* `symmetric-aes.c`, `sha512.c`, `sha2.h`: the 90s substitute `J = SHA-512/256(z || c)`.
* `test_vectors.c`, `Makefile`: the vector generator of the `standard` branch, which also prints the implicit rejection key of a random ciphertext.

Because the patched tree can be built with and without `KYBER_90S`, the build script checks that its non-90s binaries reproduce the `standard` vectors exactly. That proves the patch is nothing but the ML-KEM transform, and so the 90s vectors are ML-KEM with Kyber-90s primitives and the J substitute described in the crate documentation.

```bash
git -C kyber worktree add ../kyber-90s 518de2414a85052bb91349bcbcc347f391292d5b
git -C kyber-90s apply "$PWD/mlkem-90s.patch"
make -C kyber-90s/ref test_vectors512 test_vectors768 test_vectors1024 \
  test_vectors512-90s test_vectors768-90s test_vectors1024-90s
for k in 512 768 1024; do
  kyber-90s/ref/test_vectors$k | cmp - tvecs$k        # must be identical
  kyber-90s/ref/test_vectors$k-90s > tvecs$k-90s
done
```

Finally compare the digests:

```bash
sha256sum tvecs512 tvecs768 tvecs1024 tvecs512-90s tvecs768-90s tvecs1024-90s > SHA256SUMS
diff SHA256SUMS_ORIG SHA256SUMS
```
