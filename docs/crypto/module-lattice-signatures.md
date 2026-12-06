# Post-quantum signatures: ML-DSA

`Beryl::Crypto::V1::MLDSA44`, `MLDSA65` and `MLDSA87` (`ModuleLatticeDigitalSignature44`, `65`, `87`) are the three parameter sets of ML-DSA, the module-lattice digital signature algorithm of FIPS 204 (final, August 2024). ML-DSA-87 is security category 5, the parameter set the NSA's CNSA 2.0 suite names for signatures.

```crystal
require "beryl"

alias MLDSA87 = Beryl::Crypto::V1::MLDSA87

signing_key = MLDSA87::SigningKey.generate
signature = signing_key.sign("message")              # 4,627 bytes
encoded = signing_key.verification_key.to_slice      # 2,592 bytes, given to the other side

verification_key = MLDSA87::VerificationKey.new(encoded)
verification_key.verify("message", signature)        # => true
```

| Call | What it does | FIPS 204 |
|---|---|---|
| `SigningKey.generate` | a key from a 32-byte seed ξ drawn from `Random::Secure` | ML-DSA.KeyGen, Algorithm 1 |
| `SigningKey.from_seed(seed)` | the key the seed determines | ML-DSA.KeyGen_internal, Algorithm 6 |
| `SigningKey.new(expanded)` | reads the expanded form ρ ‖ K ‖ tr ‖ s₁ ‖ s₂ ‖ t₀ after checking it | skDecode, Algorithm 25 |
| `#sign(message, context = Bytes.empty)` | a signature, hedged with 32 fresh random bytes | ML-DSA.Sign, Algorithm 2 |
| `#seed`, `#to_slice`, `#verification_key` | the 32-byte seed (nil for a key read from its expanded form); the expanded form; the public key | |
| `#wipe` | overwrites the expanded key and the seed; the key then raises `KeyWiped` when asked to sign | |
| `VerificationKey.new(bytes)` | reads the encoded public key ρ ‖ t₁ | pkDecode, Algorithm 23 |
| `#verify(message, signature, context = Bytes.empty)` | whether the signature is valid | ML-DSA.Verify, Algorithm 3 |

| | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|
| Security category | 2 | 3 | 5 |
| `VERIFICATION_KEY_SIZE` | 1,312 | 1,952 | 2,592 |
| `SIGNING_KEY_SIZE` | 2,560 | 4,032 | 4,896 |
| `SIGNATURE_SIZE` | 2,420 | 3,309 | 4,627 |

Errors all descend from `Beryl::Crypto::Error`: `InvalidPublicKey` for a public key of the wrong size; `InvalidPrivateKey` for a private key of the wrong size or whose parts disagree; `KeySizeMismatch` for a seed that is not 32 bytes; `MessageTooLong` for a context longer than 255 bytes; `KeyWiped` for signing with a wiped key. `verify` returns false for anything that is not a valid signature and raises nothing.

## Choices

- **Pure ML-DSA only.** HashML-DSA (FIPS 204 Algorithm 4, the pre-hashed variant) is not provided: RFC 9881 §8.3 advises against it for certificates, and the CNSA 2.0 profile for TLS forbids it.
- **Hedged by default.** `sign` mixes 32 random bytes into the mask seed (FIPS 204 §3.4), so a fault or a weak random generator alone does not give the key away. The deterministic variant is reachable only through the calls the vector specs use.
- **An expanded private key is checked when it is read.** FIPS 204 gives no check for skDecode. Beryl recomputes t from ρ, s₁ and s₂ and refuses the key when its t₀ or its hash tr disagrees, or when a coefficient of s₁ or s₂ is outside −η..η. A key file altered in t₀ or tr would otherwise sign without error and produce signatures that never verify.
- **A signing key is kept in its expanded form** and decoded for each signature, and the matrix Â is expanded for each signature and each verification. This first version favors a small amount of code to review; keeping Â with the key is a later speed change that does not alter any output.

## How the code avoids leaking the private key

The design follows the pq-crystals reference code (`ref/sign.c`, `poly.c`, `rounding.c`, `reduce.c`).

- **Coefficients** are `Int32` values. Products are reduced by Montgomery's method with the wrapping operators, and `reduce`, `canonical`, `power2round` and `decompose` are shifts, multiplications and masks, so no arithmetic on a coefficient branches or indexes memory by its value.
- **Norm checks** scan every coefficient and join the verdicts with a mask before deciding. Whether an attempt is rejected, and how many attempts a signature took, do show in the time of signing; they tell about the message and the randomness and not about the key (FIPS 204 §3.4, footnote 3), and hedged signing keeps them from telling about the message.
- **Samplers.** The matrix sampler runs on the public ρ. The sampler of s₁ and s₂ rejects half-bytes of its hash output; the ones it drops are independent of the ones it keeps. The challenge sampler runs on c̃, which the signature publishes.
- **The hint** is computed only for an attempt that has passed the three norm checks, when its inputs are values of the signature about to be published.
- **Wiping.** The mask seed ρ″, the decoded s₁, s₂ and t₀, their transforms, the mask y, and every intermediate vector of the signing loop are overwritten before `sign` returns; a key wipes its expanded form and seed in `wipe` and when it is collected.
- **Verification wipes too.** FIPS 204 §3.6.3 asks verification to destroy its intermediate values, since a caller may hold a message or a signature in confidence; `verify` overwrites them before it returns.
- **Data Independent Timing.** Key generation, reading a private key and signing run inside `DataIndependentTiming.run`.

A timing-leak measurement and a secret-flow probe for ML-DSA, of the kind that cover ML-KEM-768, are not written yet.

## How it is tested

Published vectors, every one passing, each file pinned by sha256 in `spec/vectors/manifest.json`:

| Source | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 |
|---|---|---|---|
| NIST ACVP keyGen | 25 | 25 | 25 |
| NIST ACVP sigGen, pure (external with a context, internal on M′, internal on μ; deterministic and hedged) | 90 | 90 | 90 |
| NIST ACVP sigVer, pure (the same three interfaces) | 45 | 45 | 45 |
| Wycheproof verification | 180 | 210 | 241 |
| Wycheproof signing from a seed | 86 | 105 | 96 |

The ACVP HashML-DSA ("preHash") groups are skipped, since Beryl does not provide HashML-DSA. The Wycheproof verification files hold signatures with a hint that HintBitPack never writes, a response at and past the norm bound, modified parts, wrong lengths and contexts that are too long; the signing files hold cases that take many attempts and cases on a rejection bound.

`spec/beryl/crypto/v1/module_lattice_digital_signature_spec.cr` checks the ring's constants against the reference code's, the transform and its inverse, the rounding functions over the edges of each bucket, every packing width, and for each parameter set: sizes, round trips with and without a context, refusal of other messages, contexts and keys, 200 single-bit changes to a signature, seeds and expanded keys, altered private keys, and wiping.
