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

Errors all descend from `Beryl::Crypto::Error`: `InvalidPublicKey` for a public key of the wrong size; `InvalidPrivateKey` for a private key of the wrong size or whose parts disagree; `KeySizeMismatch` for a seed that is not 32 bytes; `ContextTooLong` for a context longer than 255 bytes; `KeyWiped` for signing with a wiped key. `verify` returns false for anything that is not a valid signature and raises nothing.

## Choices

- **Pure ML-DSA only.** HashML-DSA (FIPS 204 Algorithm 4, the pre-hashed variant) is not provided: RFC 9881 §8.3 advises against it for certificates, and the CNSA 2.0 profile for TLS forbids it.
- **Hedged by default.** `sign` mixes 32 random bytes into the mask seed (FIPS 204 §3.4), so a fault or a weak random generator alone does not give the key away. The deterministic variant, signing a formatted message M′ as it stands, and signing a caller-computed μ are private methods, as FIPS 204 §6 asks of the internal functions; the vector specs reach them through `spec/support/module_lattice_digital_signature_vectors.cr`. No public call takes M′, so no public call can sign in the format of HashML-DSA.
- **An expanded private key is checked when it is read.** FIPS 204 gives no check for skDecode. Beryl recomputes t from ρ, s₁ and s₂ and refuses the key when its t₀ or its hash tr disagrees, or when a coefficient of s₁ or s₂ is outside −η..η. A key file altered in t₀ or tr would otherwise sign without error and produce signatures that never verify.
- **A signing key is kept in its expanded form** and decoded for each signature, and the matrix Â is expanded for each signature and each verification. This first version favors a small amount of code to review; keeping Â with the key is a later speed change that does not alter any output.

## How the code avoids leaking the private key

The design follows the pq-crystals reference code (`ref/sign.c`, `poly.c`, `rounding.c`, `reduce.c`).

- **Coefficients** are `Int32` values. Products are reduced by Montgomery's method with the wrapping operators, and `reduce`, `canonical`, `power2round` and `decompose` are shifts, multiplications and masks, so no arithmetic on a coefficient branches or indexes memory by its value.
- **The challenge of an attempt stays secret until the attempt is accepted.** A signature takes several attempts, and the challenge c of an attempt that is rejected is never published; what an attacker learns about such challenges adds up to information about s₁ and s₂. FIPS 204 Algorithm 29 (SampleInBall) takes a time that depends on c̃, so signing uses a fixed-work form of it: 264 candidate bytes are all read and all handled alike, with masks deciding what changes. It gives the same c as Algorithm 29 (a spec compares the two over 1,500 challenges, and every vector passes through it), and it falls back on Algorithm 29 when 264 candidates do not suffice, which happens with probability below 2⁻²⁰⁰. Verification uses Algorithm 29 as written: its c̃ comes from the signature.
- **Two verdicts an attempt, grouped as FIPS 204 groups them.** The checks on z and r₀ are both computed and joined into one verdict (Algorithm 7, step 23); the check on c · t₀ and the weight of the hint are joined into a second (step 28). Each scans every coefficient. A rejected attempt shows that it was rejected at one of the two points and nothing else. How many attempts a signature took tells about the message and the randomness and not about the key (FIPS 204 §3.6.1, footnote 3), and hedged signing keeps it from telling about the message.
- **The hint** is computed with masks, since the check on its weight comes after it.
- **Samplers.** The matrix sampler runs on the public ρ. The sampler of s₁ and s₂ decides half-byte by half-byte whether to keep a piece of its SHAKE256 output; which ones it drops is revealed, and the ones it keeps stay uniformly distributed whatever was dropped (FIPS 204 Algorithm 31).
- **Every revealed value passes through `Declassification.reveal`**, so the list is short and searchable: ρ and t₁ at key generation, the sampler verdicts, the verdict on a private key that is read, the two verdicts of an attempt, c̃, z and h of the accepted attempt, and the verdict of a verification.
- **Wiping.** μ, the mask seed ρ″, the decoded s₁, s₂ and t₀, their transforms, the mask y, and every intermediate vector of the signing loop are overwritten before `sign` returns; a key wipes its expanded form and seed in `wipe` and when it is collected.
- **Verification wipes too.** FIPS 204 §3.6.3 asks verification to destroy its intermediate values, since a caller may hold a message or a signature in confidence; `verify` overwrites them before it returns.
- **Data Independent Timing.** Key generation, reading a private key and signing run inside `DataIndependentTiming.run`.

Two checks run in CI on this. The memory-checker probe (`spec/probes/secret_taint.cr` under Valgrind, on x86-64 and AArch64) generates a key, signs and verifies with all three parameter sets on secret seeds and messages and fails on any branch or memory index that depends on one. The static check (`scripts/check_secret_flow.rb`) follows the secrets through the optimized LLVM IR of ML-DSA-87 key generation, key reading and signing: the bytes of the key and the seed, every coefficient buffer the ring arithmetic reads or writes (s₁, s₂, t₀, the mask y, w and its parts, c · s₁, c · s₂, c · t₀, the hint) and c̃, in the ring functions and in the signing loop that calls them. It lists each value that passes through `Declassification.reveal`; in signing those are the three verdicts (the fixed-work sampler filled c, step 23, step 28), ρ, and the c̃, z and h of the accepted attempt. Each check carries a deliberate ML-DSA leak that it must report: a scan of private-key coefficients that stops early, a table read at an index taken from one, and a division by one (`SecretFlowProbe.leaky_coefficient_scan`, `leaky_coefficient_lookup`, `leaky_coefficient_division`), and under Valgrind an early-exit comparison on the s₁ bytes of a key made from a secret seed. A third check times the arithmetic of one signing attempt (`spec/constant_time/signature_timing_spec.cr`, the dudect method the other timing checks use): the response z = y + c · s₁ with its norm scan, Decompose, the norm scan of the low parts, packing of s₁, the fixed-work challenge sampler on one c̃ against random ones, and the hint bits, each on all-zero secrets against random ones, and the response once more on one fixed random s₁ (drawn as a key's is) against random ones. A whole signature is not timed this way, since the number of attempts differs from one signature to the next by design.

#### Timing on AMD EPYC 7763 (Zen 3)

The response check fails on most AMD EPYC 7763 runners and on no other processor. The 2026-12-11 study measured it with CI's own timing binary on GitHub's runners (commit 2b15b80718655e18eb8f477dec433c92eb882998, kept on the branch `investigation/zen3-timing-2026-12-11`; GitHub Actions runs 48722327967, 48724332984, 48726569348 and 48727653889, `spec/constant_time/zen3_study_spec.cr` there; 20,000 measurements per class, each run of the dudect method counted on its own):

| ML-DSA-87, against random s₁ | 7763 runs at 4.5 or more | largest \|t\| | sign of t | other processors |
|---|---|---|---|---|
| Whole response step, all-zero s₁ | 87 of 97, on 10 hosts | 11.25 | positive in 97 of 97 | 1 run of 470 reached 4.5 |
| The same, buffers overwritten with fresh random values before each call | 40 of 41 | 8.95 | positive in 41 of 41 | 1 of 121 reached 4.53 (AMD EPYC 9V74) |
| NTT(s₁) alone, all-zero | 31 of 44 | 7.73 | positive in 43 of 44 | none of 120 |
| The signing path (ĉ ∘ ŝ₁, inverse NTT, + y, norm scan) with ŝ₁ = 0 | 39 of 42 | 15.12 | positive in 42 of 42 | none of 120 |
| Whole response step, one fixed random s₁ | 0 of 50 | 3.11 | mixed | 2 of 311, on one AMD EPYC 9V74 host |
| The signing path, one fixed random ŝ₁ | 0 of 40 | 3.72 | mixed | none of 120 |
| Whole response step, sparse s₁ (one coefficient in eight kept) | 0 of 10 | 2.93 | mixed | none of 190 |
| Random s₁ against random s₁ | 0 of 10 | 3.31 | mixed | none of 190 |

On Zen 3, the transform, the products and the reduction run slightly slower when every coefficient they read is zero (the whole step by about 8 ns in 49.5 µs, 0.02%, the median over 139 runs of the uncut means), in each part of the step, and whatever the buffers held before. The code has no branch, table index or division on these values (the memory checker and the static check above; `objdump` of the study binary found no division in any studied function). No ML-DSA key reaches that input: s₁ is drawn from [−η, η] and ŝ₁ = NTT(s₁) is dense, and every class shaped like a key (a fixed random s₁, a sparse one, random against random, and the exact arithmetic signing runs on ŝ₁) times the same as random keys on the same hosts. So the all-zero check stays as it is, a guard against a shortcut on zeros that would show on every processor, and CI decides it the way it decides any timing failure: on a fresh runner, with the same seed, the code the first runner selected and four times the measurements (`scripts/constant_time_failures.rb`). It turns red when the replay runner is a 7763 too.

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
