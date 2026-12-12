# Key encapsulation: ML-KEM-768 and ML-KEM-1024

`Beryl::Crypto::V1::MLKEM768` (`ModuleLatticeKeyEncapsulation768`) is the module-lattice key-encapsulation mechanism of FIPS 203 (final, August 2024) with the ML-KEM-768 parameters: k = 3, η₁ = η₂ = 2, d_u = 10, d_v = 4. It is the post-quantum half of TLS's X25519MLKEM768 key exchange. It runs on SHA3-256, SHA3-512, SHAKE128 and SHAKE256 (FIPS 202), which Beryl also exposes on their own ([hashes-and-macs.md](hashes-and-macs.md#sha-3-and-shake)). Nothing here calls OpenSSL or any other C library.

```crystal
require "beryl"

alias MLKEM768 = Beryl::Crypto::V1::MLKEM768

# The side that receives: a key pair from 64 random bytes (the seeds d and z).
decapsulation_key = MLKEM768::DecapsulationKey.generate
encoded = decapsulation_key.encapsulation_key.to_slice # 1,184 bytes, sent to the other side

# The side that sends: a ciphertext and a shared secret.
encapsulation_key = MLKEM768::EncapsulationKey.new(encoded) # runs the modulus check of FIPS 203 §7.2
encapsulation = encapsulation_key.encapsulate
encapsulation.ciphertext    # 1,088 bytes, sent back
encapsulation.shared_secret # 32 bytes, kept

# The receiving side again: the same 32 bytes.
decapsulation_key.decapsulate(encapsulation.ciphertext)
```

| Call | What it does | FIPS 203 |
|---|---|---|
| `DecapsulationKey.generate` | a key from 32-byte seeds d and z drawn from `Random::Secure` | ML-KEM.KeyGen, Algorithm 19 |
| `DecapsulationKey.from_seed(d, z)` | the key the two seeds determine (for vectors, and for keys stored as their 64-byte seed) | ML-KEM.KeyGen_internal, Algorithm 16 |
| `DecapsulationKey.new(expanded)` | reads the expanded form ŝ ‖ ek ‖ H(ek) ‖ z (`DECAPSULATION_KEY_SIZE` bytes) after the hash check | §7.1, §7.3 |
| `#encapsulation_key`, `#to_slice` | the public key; the expanded form | |
| `#seed`, `#seed(&)` | the 64-byte d ‖ z of a key made by `generate` or `from_seed`, the form §7.1 recommends storing; `nil` for a key read from its expanded form or wiped; the block form yields a copy and wipes it in `ensure` | §7.1 |
| `#decapsulate(ciphertext)` | the 32-byte shared secret, with implicit rejection (raises `KeyWiped` after `wipe`) | ML-KEM.Decaps, Algorithms 18 and 21 |
| `EncapsulationKey.new(bytes)` | reads `ENCAPSULATION_KEY_SIZE` bytes after the modulus check | §7.2 |
| `#encapsulate`, `#encapsulate(message)` | a ciphertext and shared secret, from a random message or from the 32 bytes given (for vectors) | ML-KEM.Encaps, Algorithms 17 and 20 |
| `Encapsulation#wipe` | overwrites the returned shared secret once the caller has used it | |

Sizes are the constants `ENCAPSULATION_KEY_SIZE`, `DECAPSULATION_KEY_SIZE`, `CIPHERTEXT_SIZE` and `SHARED_SECRET_SIZE`: 1,184, 2,400, 1,088 and 32 bytes for ML-KEM-768, and 1,568, 3,168, 1,568 and 32 for ML-KEM-1024.

Errors all descend from `Beryl::Crypto::Error`: `InvalidEncapsulationKey` for an encapsulation key of the wrong size or with a coefficient not below q; `InvalidDecapsulationKey` for a decapsulation key of the wrong size, whose stored hash does not match its encapsulation key, or whose embedded encapsulation key fails the modulus check, `KeySizeMismatch` for seeds or a message that are not 32 bytes; `CiphertextSizeMismatch` when a ciphertext is not `CIPHERTEXT_SIZE` bytes; `KeyWiped` when `decapsulate` is called on a wiped key. For a live key, a wrong length is the only way `decapsulate` raises: any ciphertext of `CIPHERTEXT_SIZE` bytes gets a secret, and one that was not made for this key gets J(z ‖ c), a value unrelated to the real secret, so a caller learns nothing from which it got.

### Choices that differ from some other libraries

- **The embedded encapsulation key is checked too.** FIPS 203 §7.3 asks only for the hash check when an expanded key is read; Beryl also runs the §7.2 modulus check on the encapsulation key inside it. ŝ itself is reduced mod q as it is read, as ByteDecode₁₂ specifies, rather than checked, so reading it does not branch on secret data.
- **The matrix Â is expanded once per key.** An `EncapsulationKey` keeps Â beside t̂ (4.5 KiB for ML-KEM-768, 8 KiB for ML-KEM-1024), so encapsulating to the same key many times, and the re-encryption inside every decapsulation, skip the k² SHAKE128 samplings (9 and 16).

## ML-KEM-1024

`Beryl::Crypto::V1::MLKEM1024` (`ModuleLatticeKeyEncapsulation1024`) is the same mechanism with the ML-KEM-1024 parameters (k = 4, η₁ = η₂ = 2, d_u = 11, d_v = 5): security category 5, the parameter set the NSA's CNSA 2.0 suite names for key establishment. Its calls, errors and guarantees are those of `MLKEM768` above, because both come from one definition (`ModuleLatticeKeyEncapsulation.define_parameter_set` in `src/beryl/crypto/v1/module_lattice_key_encapsulation.cr`); only the sizes differ.

| | ML-KEM-768 | ML-KEM-1024 |
|---|---|---|
| `ENCAPSULATION_KEY_SIZE` | 1,184 | 1,568 |
| `DECAPSULATION_KEY_SIZE` | 2,400 | 3,168 |
| `CIPHERTEXT_SIZE` | 1,088 | 1,568 |
| `SHARED_SECRET_SIZE` | 32 | 32 |
| Matrix Â kept with a key | 4.5 KiB | 8 KiB |

Published vectors for ML-KEM-1024, every one passing: 80 NIST ACVP cases (25 keyGen, 25 encapsulation, 10 decapsulation, 10 encapsulation-key checks, 10 decapsulation-key checks) and 580 Wycheproof cases (`mlkem_1024_keygen_seed_test.json` 100, `mlkem_1024_test.json` 202, `mlkem_1024_encaps_test.json` 269, `mlkem_1024_semi_expanded_decaps_test.json` 9), pinned by sha256 in `spec/vectors/manifest.json`. The differential run against libcrypto, the timing-leak measurement and the two secret-flow probes described below each run on ML-KEM-1024 as well as on ML-KEM-768: the compiler emits separate code for each parameter set, so each is checked on its own.

## How the code avoids leaking secrets

The design follows Go's `crypto/internal/fips140/mlkem` (Filippo Valsorda's implementation, checked against the pq-crystals reference code); the file headers name it.

- **Coefficients** are `UInt16` values below q = 3329. Products are reduced by Barrett's method with the wrapping operators, and every conditional subtraction of q is a mask built from the sign bit, so no arithmetic on a coefficient branches.
- **Compression** (⌈(2^d / q) · x⌋) uses Barrett's quotient and two masked comparisons in place of a division, whose time on some processors depends on the dividend (the KyberSlash class of leaks).
- **Sampling.** The centered binomial sampler counts bits with shifts and masks. The matrix sampler (rejection sampling from SHAKE128) is the one variable-time part, and it reads only ρ, which the encapsulation key publishes; key generation passes ρ through `Declassification.reveal` before using it.
- **Decapsulation** decrypts, re-encrypts, and compares the result with the ciphertext by accumulating the exclusive or of every byte; the choice between K′ and J(z ‖ c) is `ConstantTimeSelection.copy_if`, whose mask passes a value barrier so the optimizer cannot turn it back into a branch.
- **Wiping.** The decrypted message, G's output, J's output, the re-encryption, the noise vectors and the sponge states that absorbed a secret are overwritten with `SecretWiping` before the call returns; a key wipes ŝ and z when it is collected.
- **Data Independent Timing.** Key generation, encapsulation and decapsulation run inside `DataIndependentTiming.run`, as every other private-key operation in Beryl does.

## How it is tested

### Published vectors: 655 ML-KEM-768 cases, every one passes

| Source | Test group | Cases |
|---|---|---|
| NIST ACVP (`usnistgov/ACVP-Server` commit `c719d09b`), `ML-KEM-keyGen-FIPS203` | keyGen AFT: ek and dk from (d, z) | 25 |
| NIST ACVP, `ML-KEM-encapDecap-FIPS203` | encapsulation AFT: c and K from (ek, m) | 25 |
| | decapsulation VAL: valid and modified ciphertexts | 10 |
| | encapsulationKeyCheck VAL (§7.2) | 10 |
| | decapsulationKeyCheck VAL (§7.3) | 10 |
| Wycheproof (`C2SP/wycheproof` commit `65ca4947`) | `mlkem_768_keygen_seed_test.json` | 100 |
| | `mlkem_768_test.json`: seed, ek, decapsulation, including the strcmp, implicit-rejection and malleable-ciphertext cases and seeds and ciphertexts of the wrong length | 201 |
| | `mlkem_768_encaps_test.json`: including 112 keys that fail the modulus check and keys of the wrong length | 265 |
| | `mlkem_768_semi_expanded_decaps_test.json`: the 2,400-byte key, wrong lengths, corrupted hash and embedded key | 9 |

ACVP's vector sets are read as NIST publishes them: inputs from `prompt.json`, answers from `expectedResults.json`, matched by group and case id. The suite prints the count of each group after the run.

The quick suite also runs 1,000 random key pairs through encapsulate and decapsulate, and checks that a ciphertext with one bit flipped (at six positions spread over both parts) decapsulates to SHAKE256(z ‖ c′, 32) and not to the real secret.

### Differential against OpenSSL 4.1.0

`spec/differential/libcrypto_kem_differential_spec.cr`, 100,000 cases for each parameter set in CI. Each case draws d, z and two messages and checks that:

- both libraries derive byte-identical encapsulation and decapsulation keys from (d, z);
- OpenSSL, encapsulating to Beryl's key with the message as its `ikme`, produces the ciphertext and secret Beryl's `encapsulate(message)` produces, and Beryl decapsulates it to that secret;
- Beryl, encapsulating to OpenSSL's key, produces a ciphertext OpenSSL decapsulates to Beryl's secret;
- with one random bit of that ciphertext flipped, both reject implicitly to the same secret.

CI runs it on Linux x86-64 and AArch64 against OpenSSL 4.1.0 built from its pinned release tarball (the runners' own OpenSSL 3.0 has no ML-KEM).

### Constant time, three methods

- **Timing** (`spec/constant_time/kem_timing_spec.cr`, dudect method, |t| under 4.5, two runs of three, with balanced shuffled batches so both classes record at least the requested count): decapsulation of one fixed ciphertext against random ciphertexts; decapsulation of valid ciphertexts against the same ciphertexts with a bit flipped (the comparison and the choice of secret); a fixed-message end-to-end decapsulation measurement comparing a valid ciphertext against an invalid one with bit 0 of byte 0 flipped so K-PKE.Decrypt recovers the exact same m′ (holding m′, G(m′ ‖ h) and K-PKE.Encrypt identical across both classes while K-PKE.Decrypt and J(z ‖ c) still process the distinct ciphertexts); and K-PKE key generation under all-zero σ and z against random ones, with ρ held fixed, since the matrix sampler's time follows the public ρ. On an Apple M-series Mac at 1,000,000 measurements per class: fixed against random ciphertexts |t| = 4.1 and 3.81, valid against invalid 2.54 and 1.72, key generation 2.53 and 2.34 (at 100,000 per class: 2.31 and 1.97, 2.07 and 1.35, 2.7 and 1.74). A first version of the key-generation check varied d itself, and so ρ; it showed |t| near 1,600, the matrix sampler following the public ρ, which is why ρ is now held fixed. At 10,000,000 per class (the count §4 of the plan sets): fixed against random ciphertexts gave |t| = 3.74 and 4.17 in 15.5 minutes on Apple M1 Max. Earlier random-coin-flip runs on an isolated Apple M4 (`m4-mini-01`, `--whole-mac`, 2026-12-11, ~9,999,872 average per class out of 19,999,744 total) gave: valid against invalid with one random bit flipped (seed `0xe3fcec5ff9b1521d`, 16.4 minutes for both sets) |t| = 3.46 and 1.71 on ML-KEM-768 and |t| = 2.83 and 2.0 on ML-KEM-1024; valid against invalid holding m′ fixed |t| = 1.59 and 1.72 on ML-KEM-768 (seed `0xf5bdc1546cc47acd`), while ML-KEM-1024 saw one disturbed run (`t = +1.38, -14.37, -6.32` with uncut means within 0.7 ns) that did not reproduce on exact replay of `0xf5bdc1546cc47acd` (|t| = 2.06 and 2.46 on ML-KEM-768; |t| = 3.08 and 3.25 on ML-KEM-1024) or on fresh seed `0x123456789abcdef0` (|t| = 1.57 and 2.32 on ML-KEM-768; |t| = 1.69 and 2.08 on ML-KEM-1024). Balanced-batch runs guaranteeing 10,000,384 recorded measurements in each class are appended below once complete. CI runs 100,000 per class (100,352 recorded per class), pinned to one core.
- **Memory checker** (`spec/probes/secret_taint.cr` under Valgrind): the seeds d and z, the message, and ŝ and z of an expanded key read back are undefined memory; Memcheck reports no branch or address computed from them through key generation, encapsulation, and decapsulation of a valid and an altered ciphertext. Run under Valgrind 3.26 on Linux AArch64 for this change (0 errors; the leaky run exits 99); CI runs it on x86-64 and AArch64.
- **Compiled code** (`scripts/check_secret_flow.rb`): the checker treats every pointer that ML-KEM's polynomial arithmetic and the Keccak permutation receive as secret memory, and the matrix sampler as a function for public data that a secret may reach only through `Declassification.reveal`. Leaks planted for the test (a branch on a coefficient in compression, a table read indexed by a coefficient in the NTT) were both reported.

## Speed

Measured against OpenSSL 4.1.0 on an Apple M1 Max (`bench/kem_against_libcrypto.cr`, 2026-12-04): ten rounds per row, each arm two seconds of processor time per round, the arms taking turns of about 5 ms. Informational; no gate depends on it.

| Algorithm | Operation | Beryl operations/s (median) | libcrypto operations/s (median) | Beryl against libcrypto (median of rounds) | Paired 95% interval |
|---|---|---|---|---|---|
| ML-KEM-768 | key generation | 36,870 | 25,747 | 1.44× as fast | 1.43× to 1.45× as fast |
| ML-KEM-768 | encapsulate | 86,799 | 38,124 | 2.28× as fast | 2.27× to 2.28× as fast |
| ML-KEM-768 | decapsulate | 55,256 | 24,858 | 2.22× as fast | 2.21× to 2.23× as fast |
| SHAKE128 | 16 KiB message, 32 bytes out | 672.0 MB/s | 1,046.6 MB/s | 1.56× slower | 1.56× slower |
| SHA3-256 | 16 KiB message | 551.1 MB/s | 860.6 MB/s | 1.56× slower | 1.56× slower |

Encapsulation and decapsulation gain most from keeping the expanded matrix with the key. The Keccak permutation is portable Crystal; OpenSSL runs it on the ARMv8.2 SHA-3 instructions (`eor3`, `rax1`, `bcax`), which is the gap on the last two rows and the next speed step.
