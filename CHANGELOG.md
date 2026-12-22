# Changelog

## 0.2.14 (2026-12-22)

- Security fixes in certificate verification; upgrade.
- Upgrade note — certificate verification counts its work instead of time.
  `ChainVerification::Limits` has the new `largest_work_unit_count` (default
  50,000,000), and `largest_elapsed_time` defaults to `Time::Span::MAX`, no
  limit; before, it was 50 ms. The same chain now gets the same answer on a
  busy machine. To keep a clock limit as well, pass
  `largest_elapsed_time: 50.milliseconds`. A TLS peer refused for a spent
  budget gets the same alert, and the message now begins "the certificate
  check ran out of its budget before it reached a verdict", or "the client
  certificate check ..." on a server. A chain presented with a dense mesh of
  cross-signed intermediates can reach the new budget: 30 certificates in 7
  layers of 4 did. Raise `largest_work_unit_count` for such chains. Both
  settings are for a program that calls `ChainVerification` itself. Beryl's
  two TLS verifiers use the defaults and have no setting for them; they get
  at most 10 certificates by default, too few to reach the budget with such
  a mesh. A TLS program that needs other limits passes a
  `TLS::CertificateVerifier` of its own. `docs/certificates.md` has the
  measured sizes.
- Upgrade note — `Certificates::DistinguishedName#to_s` writes values as
  RFC 4514 section 2.4 does: `O=Example, Inc.` prints as
  `O=Example\, Inc.`, and a character that shows nothing is written in
  hexadecimal. A name of more than 512 printed bytes is cut and marked, and
  an object identifier's `to_s` shows at most 32 arcs. `inspect` on a
  `DistinguishedName` prints this form too, where it printed the raw
  structure before. `Certificates::GeneralName#to_s` and `#inspect` also
  printed the raw structure; they now print the name, such as
  `"www.example.com"` or `192.0.2.1`, with the same limit. An address that
  is not 4 or 16 bytes long, such as a constraint with its mask, prints in
  hexadecimal. Compare names with `==`, not by their printed form.
- `TrustStore.from_directory(path : String)` loads OpenSSL-style hashed
  certificate entries such as `5ad8a5d6.0` in filename order. It follows
  hashed symlinks and ignores unhashed files and CRLs. It skips unreadable
  or nonregular entries. Malformed PEM discards the entire file and logs a
  `Certificates::MalformedCertificate` naming its path. An unreadable DER
  certificate in valid PEM is skipped individually.
- The directory limits are `largest_file_count : UInt16` (default 1,024
  hashed entries), `largest_file_bytesize : UInt32` (default 1 MiB, at most
  `Int32::MAX`) and `largest_total_bytesize : UInt32` (default 16 MiB).
  Exceeding a limit, a limit of 0, an invalid directory or reading fewer
  bytes than the open file reported raises `Certificates::Error`.
  `TrustStore.from_pem` accepts `largest_text_bytesize : UInt32` (default
  4 MiB, 1 through `Int32::MAX`).
- Upgrade note — stricter PEM bodies in `Encoding::PEM.decode_blocks`
  (and so `decode`, `TrustStore.from_pem` and every PEM reader). Empty
  bodies still decode to `Bytes.empty` (CERT-14). Before, a body was
  limited only by the text limit; now each body is capped at
  715,827,880 bytes (`PEM::LARGEST_BASE64_BYTESIZE`) even when the text
  limit is raised, raising `LimitExceeded`. Before, padding inside a group
  (`AA=A`) slipped past the padding check and could raise `Base64::Error`;
  now it raises `MalformedEncoding`, as a non-ASCII byte does. The unclosed-block and mismatched-END messages no
  longer quote the labels: they read "a PEM block is never closed" and
  "the END label differs from the BEGIN label (line N)".

## 0.2.13 (2026-12-18)

Wiped keys now refuse to be used, AES-GCM enforces the NIST limits for
short tags and non-12-byte nonces, a TLS server refuses `oid_filters` in a
ClientHello, the Edwards25519 base-point tables are built in place,
boundary specs cover the remaining RFC 8446, RFC 5280, X.690 DER and
RFC 7468 PEM limits, and Intel Macs are no longer supported. Read the
upgrade notes below if you call `AESGCM` with 4- or 8-byte tags or
non-12-byte nonces, encrypt more than `Int32::MAX` bytes with an AEAD,
use a key after `wipe`, build `TLS::Limits` or call
`TLS::KeySchedule.expand_label`, run a TLS server whose clients send
`oid_filters`, or use the Compatibility AES-CBC/CTR size helpers.

- Upgrade note — wiped keys raise `Beryl::Crypto::KeyWiped` (#252).
  `public_key`, `shared_secret`, `sign`, `sign_digest`, `sign_with_nonce`
  and `decapsulate` on a wiped `X25519::PrivateKey`, `P256::PrivateKey`,
  `P384::PrivateKey`, `MLKEM768::DecapsulationKey` or
  `MLKEM1024::DecapsulationKey`, and `TLS::KeyExchange#public_key_bytes`
  and `#shared_secret` after a wipe, raise `KeyWiped`; before, they worked
  on zeroed key bytes. `PrivateKey#dup` on X25519, P-256 and P-384 returns
  an independent copy. `DecapsulationKey#seed(&)` yields a copy of the
  seed and wipes it after the block. A TLS client wipes a refused session
  ticket's PSK as soon as it refuses the ticket, and its first ClientHello
  key shares when the handshake ends.
- Upgrade note — AES-GCM limits from NIST SP 800-38D (#245). 4-byte tags
  allow at most 1,024 bytes of ciphertext plus AAD and 2,048 decryptions
  per instance; 8-byte tags allow 32,768 bytes and 2^32 decryptions
  (Appendix C), raising `MessageTooLong` or the new
  `Beryl::Crypto::InvocationLimitReached`. Once an instance has used a
  nonce that is not 12 bytes, the 2^32 + 1st encryption raises
  `InvocationLimitReached` (section 8.3). An AEAD `encrypt` whose output
  would pass `Int32::MAX` raises `MessageTooLong`, and `encrypt(into:)`
  raises `OutputSizeMismatch` with the 64-bit size it needs (before, both:
  `OverflowError`). Tags of 12 to 16 bytes with 12-byte nonces are
  unaffected.
- Upgrade note — `TLS::ServerHandshake` refuses `oid_filters` (extension
  48) in a ClientHello with `illegal_parameter` (RFC 8446 section 4.2);
  before, it ignored it (#249).
- Upgrade note — TLS argument checks (#235). `TLS::Limits.new` raises
  `ArgumentError` ("a handshake timeout must be positive") for a zero or
  negative `handshake_timeout`; before, it accepted one.
  `TLS::KeySchedule.expand_label` raises `ArgumentError` for a length
  below 0 or above 65,535; before, it raised `OverflowError`. A context
  over 255 bytes raised `ArgumentError` before too, and its message now
  names the context length.
- Upgrade note — narrower result types (#271).
  `Compatibility::AESCBC::Encryption.output_bytesize_for` and
  `Compatibility::AESCBC::Decryption.output_bytesize_for` return `UInt32`
  (was `Int32`); `Compatibility::AESCTR.block_count_for` returns `UInt32`
  (was `UInt64`) and `Compatibility::AESCTR.step_for` returns
  `{UInt32, UInt32}` (was `{UInt64, Int32}`). The values are unchanged.
  A caller that slices or sizes `Bytes` with a result converts it with
  `.to_i32`; one that adds it to a `UInt64` counter converts it with
  `.to_u64`. The internal `TLS::KeyExchange.decode_uncompressed_point` takes
  the point length as `UInt8`, and `TLS::Secp384r1Exchange::SHARE_BYTESIZE`
  is `97_u8`.
- Intel Macs (macOS on x86-64) are not supported as of 0.2.13: Beryl
  supports Linux on x86-64 and AArch64 and macOS on Apple Silicon, and CI
  runs the SHA-384/512 hash specs on Windows x86-64. CI no longer runs a
  macOS x86-64 job. The x86-64 SHA-384/512 assembly crashed on Intel Macs
  (#286, in 0.2.12 too), so a build for one hashes with the portable code;
  that build is not tested. Linux and Windows x86-64 keep the assembly.
- `Edwards25519Group` builds its 64 base-point window tables in place and
  reads them through a pointer, without copying `StaticArray` values; the
  constant's type and values are unchanged (#258).
- Boundary specs for RFC 8446 post-handshake messages, session cache and
  key schedule (#235, #249), RFC 5280 limits (#251), and X.690 DER and
  RFC 7468 PEM limits (#250).
- CI: pushes to `main` queue without canceling one another (#269); the
  SHA-384/512 assembly runs on Windows x86-64 (#281); a failed interop
  cell prints the server's output (#282); the CNSA 2.0 `unknown_ca` spec
  holds its verifier clock still (#278).
- Docs: the contributor guide and issue forms (#272, #276), private
  reporting for reader crashes (#275), the README brand art (#277), and
  corrections in the TLS and cipher API docs (#279).

## 0.2.12 (2026-12-12)

Two security fixes in the Compatibility AES-CTR and AES-CBC APIs, plus
`secp384r1` TLS key exchange, `P384::PrivateKey` signing and ECDH,
`TLS::Socket#io`, CNSA 2.0 profile follow-ups, ChaCha20 CPUID vector
verification, changed-path CI selection, and RFC/FIPS/X.509 boundary test
suites. The two security fixes address (1) an AES-CTR block-count `Int32`
overflow that could wrap the counter and reuse keystream on very large
inputs (#263), and (2) an AES-CBC decryption failure path that returned
`nil` without zeroing the caller's destination buffer, leaving partial or
prior plaintext on failure (#264). Exposure is limited to direct callers of
the 0.2.11 `Compatibility::AESCTR` and `Compatibility::AESCBC` APIs: TLS
1.3 and all other in-tree paths (`src/beryl/tls/`, `src/beryl/certificates/`,
`src/beryl/crypto/v1/`) use `V1::AESGCM` and `V1::ChaCha20Poly1305` and do
not call these Compatibility APIs. Update promptly if you call
`Compatibility::AESCTR` or `Compatibility::AESCBC` directly, or for
`secp384r1` key exchange and `TLS::Socket#io`.

- Security — AES-CTR (`Compatibility::AESCTR`): fixes an `Int32` block-count
  overflow in `#xor_keystream` before conversion to `UInt64`, which could
  otherwise wrap the counter and reuse keystream on very large inputs
  (`remaining >= Int32::MAX - 15`, 2,147,483,632 bytes). Adds
  `AESCTR.block_count_for` and `AESCTR.step_for` with `UInt64` counter math
  and boundary specs at the largest fitting input and one block past it.
  Exposure is limited to direct callers of `Compatibility::AESCTR`
  introduced in 0.2.11; TLS and other in-tree paths do not call it. (#263)
- Security — AES-CBC (`Compatibility::AESCBC`): fixes `#decrypt(..., into:)`
  returning `nil` before wiping the caller's destination buffer on malformed
  ciphertext lengths (under `padding: :pkcs7` or `padding: :none`) or empty
  PKCS#7 ciphertext, which could leave partial or prior plaintext in a
  reused destination buffer on failure. Validates non-empty destination
  slices are writable before any write or wipe (`ArgumentError` without
  modifying backing storage for non-empty read-only slices such as
  `String#to_slice`, while still accepting `Bytes.empty`), widens
  `padded_bytesize` and streaming `Encryption`/`Decryption` size arithmetic
  to `Int64` (raising `Beryl::Crypto::MessageTooLong` past `Int32::MAX` and
  `ArgumentError` on invalid counts), moves `Decryption#final` pending-block
  cleanup into `ensure` so retained bytes are zeroed on every exit, and
  fixes conflicting empty-input streaming docs. Exposure is limited to
  direct callers of `Compatibility::AESCBC` (the `padding: :none` and
  streaming APIs arrived in 0.2.11); TLS and other in-tree paths do not call
  it. (#264)
- TLS: `secp384r1` key exchange (`NamedGroup::Secp384r1`,
  `Secp384r1Exchange`). `list_of_groups` previously defaulted to
  `[X25519MLKEM768, X25519, Secp256r1]` and now appends `Secp384r1` last
  on both sides (`[X25519MLKEM768, X25519, Secp256r1, Secp384r1]`); the
  client still sends no share for it, so the default stays
  X25519MLKEM768. A server that takes secp384r1 alone gets it through a
  HelloRetryRequest, and a client that offers it alone gets it from a
  Beryl server. A share other than a 97-byte uncompressed point on the
  curve ends the handshake with `illegal_parameter`. (#212)
- TLS: each connection that does not negotiate a post-quantum group
  (`X25519MLKEM768` or `MLKEM1024`) now logs one warning to `beryl.tls`
  naming the group it used (previously classical connections wrote no log
  entry, so operators with the default `:info` log level will now see
  this line). The connection goes ahead. (#212)
- Crypto: `P384::PrivateKey` (key generation, ECDSA signing with SHA-384
  and RFC 6979 nonces, ECDH), on the constant-time code P-256 uses.
  Checked by RFC 6979 A.2.6, CAVP SigGen and Wycheproof
  `ecdh_secp384r1_ecpoint_test.json`, the timing and secret-flow probes,
  and the libcrypto differential. (#212)
- TLS: adds the public read-only `Beryl::TLS::Socket#io : IO` accessor
  returning the underlying transport so callers no longer need direct
  instance-variable access (`socket.@io`). (#244)
- TLS & Certificates: CNSA 2.0 profile follow-ups aligning `TLS::Context`,
  `WebPkiVerifier`, and documentation. (#246)
- Crypto: verifies ChaCha20 processor-instruction dispatch against an
  independent portable reference and RFC 8439 §2.3.2 / §2.4.2 vectors. (#243)
- CI: adds pull-request concurrency cancellation and changed-path check
  selection (`scripts/ci_changes.rb`) that fails closed to the full suite on
  selector errors, renames, shared helpers, release branches, and pushes to
  `main`. (#253)
- Boundary specs: adds boundary test suites and updates `docs/rfc-map.md`
  across hashes, MACs and KDFs (FIPS 180-4, RFC 1321, FIPS 202, RFC 2104,
  RFC 5869, RFC 8018), ciphers and AEADs (FIPS 197, SP 800-38A, RFC 5116,
  RFC 8439, XChaCha20-Poly1305), public-key and post-quantum primitives
  (FIPS 203 ML-KEM, FIPS 204 ML-DSA, RFC 8017 RSA, X.690 DER, RFC 7748
  X25519, RFC 8032 Ed25519, SEC 1 EC, FIPS 186-5 ECDSA, IEEE 1363 ECDSA,
  RFC 3279 strict DER ECDSA), TLS 1.3 handshake, SNI, ALPN, PSK and
  certificates (RFC 6066, RFC 7301, RFC 8446), and X.509 certificate
  verification limits (RFC 5280). (#219, #220, #221, #222, #223, #224, #225,
  #226, #227, #228, #229, #230, #231, #232, #233, #234, #236, #237, #238,
  #239, #240, #241, #242, #247, #248, #256, #257)

## 0.2.11 (2026-12-11)

New hashes and AES modes, and faster compiles. SHA3-224, SHA3-384 and
SHA-512/224 join the hashes; AES-CTR is new, and AES-CBC takes whole
blocks without padding and a message in parts. The assembly macros build
their text in linear time, so type inference of a program that uses the
hashes and ciphers allocates a third to two thirds less. A certificate
that carries a critical policyConstraints extension now fails
verification, and a TLS write longer than a key's remaining record limit
now splits across KeyUpdates. Update for the new algorithms, the faster
builds, or the TLS key-limit fix, and check the certificate change if you
verify chains that carry that extension. Constant-time checks now draw
every input from a logged seed, and CI replays a failed check on a fresh
runner before it fails the build.

- Constant-time checks: every timing check draws its key, fixed input and
  random inputs from one seed (`BERYL_CONSTANT_TIME_SEED`, printed on each
  report line) and prints the seed, stream, classes and inputs when it
  fails, so any failure can be run again on the same inputs. Each report
  line also gives each run's signed t and the two classes' mean times.
  CI decides a failed timing check on a fresh runner: the job "Constant-time
  checks" replays each failed example there with the same seed, built to
  select the code the first runner ran (`spec/probes/processor_dispatch.cr`),
  at four times the measurements, and fails when it fails again; it refuses
  a replay on a runner that cannot select that code. The threshold stays
  4.5. A new check times ML-DSA-87's
  response step under one fixed random s₁. The study behind this (AMD EPYC
  7763 runners: ML-DSA-87's response step under an all-zero s₁, P-256
  signing under the nonce 1, the generator multiplication by 1) is in
  docs/crypto/module-lattice-signatures.md and docs/crypto/public-key.md:
  the ML-DSA difference needs an all-zero s₁, which no key has, and the
  remaining differences follow the host, not the code. (#218)
- Compile time: the ARMv8 and x86-64 assembly macros collect their text as
  an array of pieces and join it once, where they added each piece to a
  growing string (which copied the whole string on every addition).
  Type inference of a program that uses Beryl's hashes and ciphers
  allocates a third to two thirds less: 1,021 MB to 369 MB for a probe of
  every hash and cipher built for arm64, 993 MB to 401 MB for x86-64, and
  1,836 MB to 1,202 MB for a reference web application on arm64. The
  assembly is byte for byte what it was: a new spec
  (`spec/beryl/crypto/assembly_templates_spec.cr`) builds every expansion
  for both processors and compares it with the recorded text. (#216)
- Hashes: SHA3-224 and SHA3-384 (FIPS 202, `V1::SHA3_224` and
  `V1::SHA3_384`) and SHA-512/224 (FIPS 180-4 §6.6, `V1::SHA512_224`),
  each a `::Digest`. They pass the NIST CAVP short-message, long-message
  and Monte Carlo files, which are pinned by sha256 like the others, and
  OpenSSL's digests at the lengths where their padding changes shape.
  SHA-512/224 runs on the same SHA-512 instructions as SHA-512. (#211)
- Ciphers: AES-CTR (`Compatibility::AESCTR`, SP 800-38A §6.5) under
  16, 24 and 32-byte keys, counting a 16-byte initial counter block up
  as one 128-bit number that wraps at 2^128 as OpenSSL does. It runs on
  the counter-mode code AES-GCM already uses, cut where the counter's
  last four bytes wrap. (#214)
- Ciphers: AES-CBC takes `padding: :none` (a message of whole blocks,
  `MessageNotWholeBlocks` otherwise), and AES-CBC and AES-CTR take a
  message in parts with `start_encryption` and `start_decryption`
  (`update`, then `final`). New errors `MessageNotWholeBlocks` and
  `StreamEnded`. Both modes pass the SP 800-38A Appendix F examples,
  whole and split at every byte, and the cipher differential against
  libcrypto, which now covers them. (#214)
- TLS: `TLS::Socket` now enforces `Limits#largest_record_count_per_key`
  across a single long write instead of checking it once per write. A
  write spanning more records than the sending key has left is sealed in
  parts with a KeyUpdate between them, with the retiring KeyUpdate as the
  one record sealed past the limit (RFC 8446 §5.5). Outgoing fragment
  sizing from a peer's `record_size_limit` now goes through one method,
  `RecordLayer.largest_fragment_bytesize_within`, shared by
  `ServerHandshake` and `Socket`. New boundary specs cover the TLS 1.3
  record layer (RFC 8446 §§5, 5.1, 5.2, 5.3, 5.5 and 6: content types,
  plaintext, ciphertext and inner-plaintext length limits, the 2^64 - 2
  sequence-number cap, per-key record limits and split long writes,
  change_cipher_spec shape, and 2-byte alert records) and RFC 8449 §4
  `record_size_limit` (accepted range 64..65,535 and outgoing fragment
  caps), checking the error class, message and alert description on every
  refusal. (#209)
- Certificates: refuse a critical policyConstraints extension Beryl does
  not process (RFC 5280 §4.2). Beryl does not run the certificate policy
  processing of RFC 5280 §6.1 that acts on requireExplicitPolicy and
  inhibitPolicyMapping, so policyConstraints leaves
  `Certificate::LIST_OF_UNDERSTOOD_EXTENSIONS` and a certificate that
  carries it critical (leaf, intermediate or trust anchor) now fails
  verification with "an unknown critical extension". A non-critical
  policyConstraints was already refused (RFC 5280 §4.2.1.11 requires it
  critical). (#192)

## 0.2.10 (2026-12-08)

TLS connections used from several threads end cleanly whichever thread
closes them, and a TLS client's GREASE draw always ends. Update if your
program opens TLS connections as a client, or uses one from more than one
thread.

- TLS: a read or write that meets keys another fiber wiped now ends as
  the connection's end, not with `Crypto::KeyWiped`. A failed write (a
  peer that went away) wipes the connection's keys at once. A fiber
  blocked in `read` that then got the peer's last bytes, or a second
  writer waiting on the write lock, raised `KeyWiped`, which is neither an
  `IO::Error` nor a `TLS::Error`, so servers reported an unhandled
  exception. Both now raise `ConnectionClosed` (as `ConnectionFailed`, an
  `IO::Error`, with `is_raising_io_errors`); a read raises `IO::Error`
  "Closed stream" when the other fiber closed the socket. `KeyWiped` on a
  connection that neither closed nor failed still raises.
  (amberframework/amber#1542)
- TLS: a connection closed or failed on one thread while another uses its
  keys ends cleanly there too. A record opened or sealed, a session ticket
  key or exported keying material derived, or a KeyUpdate or handshake
  finished while the secrets are being wiped is refused, and the other
  thread sees the connection's end.
- TLS: small writes are gathered under the write lock. A write on one
  thread while another closed or wrote to the connection could send bytes
  out of order or left over in the buffer. A small write now waits while
  another fiber's write holds the lock, so a fiber that must keep reading
  leaves writing to another.
- TLS: `flush` from another fiber while a server handshake runs leaves the
  handshake's records to the handshake. It could send some of them twice or
  out of order, and the handshake failed.
- TLS client: drawing the six GREASE values of a ClientHello always ends.
  About 1 connection in 100,000 drew random bytes that kept it looping.
  (#85)
- Certificates: a wildcard is refused only when it covers a suffix from
  the ICANN section of the Public Suffix List (`*.com`, `*.co.uk`), as
  CA/Browser Forum baseline requirements §3.2.2.6 and Chromium read it.
  A wildcard directly under a PRIVATE-section suffix now matches, so the
  certificates Amazon S3 presents for virtual-hosted bucket names
  (`*.s3.us-east-2.amazonaws.com`, `*.s3.amazonaws.com`) verify, as do
  `*.appspot.com` and `*.github.io`. `PublicSuffixList.public_suffix?` is
  renamed `icann_public_suffix?` to say which rules it reads. (#81)

## 0.2.9 (2026-12-07)

Post-quantum TLS from end to end: ML-DSA signatures (FIPS 204) in
certificates and in the handshake, ML-KEM-1024 (FIPS 203) and its TLS
group, and a CNSA 2.0 profile that holds every connection of a context to
ML-KEM-1024, ML-DSA-87 and `TLS_AES_256_GCM_SHA384`. The TLS parts are
opt-in: the `MLKEM1024` group, the ML-DSA schemes on a client, and the
profile. Certificate chain verification accepts ML-DSA keys and signatures
with no setting, as it accepts Ed25519. Session tickets move to format 3,
so a ticket sealed by 0.2.8 gets a full handshake. `Socket#flush` also
takes its write lock once instead of three times.

- Specs: the write-lock specs check that the KeyUpdate a peer asked for
  goes out before the next record (RFC 8446 §4.6.3) and only once, and a
  broken write lock now fails them within seconds with a message instead
  of stalling the run. `Socket#flush` reads as one block; its behavior is
  unchanged. (#79)
- TLS: `Socket#flush` takes the write lock once, where it took it three
  times (sealing the gathered plaintext, the nested record write, then the
  IO flush). Records, sequence numbers, KeyUpdates, close_notify and the
  handling of a failed write are unchanged; a WebSocket or HTTP/2 server
  that flushes each message saves two lock takes per message. (#78)
- TLS: `Context#require_cnsa_2_profile` holds every connection of a
  context to the CNSA 2.0 profile for TLS 1.3
  (draft-becker-cnsa2-tls-profile-07): `TLS_AES_256_GCM_SHA384`,
  `MLKEM1024` and `mldsa87` alone, ML-DSA-87 chains on both ends,
  resumption only of sessions established under it, and no handshake
  while a setting breaks it. It applies the profile's negotiation
  rules and is not a validation
  ([docs/tls.md](docs/tls.md#the-cnsa-20-profile)). (#74)
- TLS: session tickets move to format 3, which records whether the
  session met the CNSA 2.0 profile. A 0.2.9 server does not open a ticket
  sealed by 0.2.8 (format 2) and gives its client a full handshake, so
  servers that share a ticket key during a rolling upgrade refuse each
  other's tickets until all of them run 0.2.9. (#74)
- TLS: `Context#list_of_signature_schemes=` on both `Context::Client` and
  `Context::Server` validates the list at assignment time, raising
  `ArgumentError` if it is empty or names any scheme Beryl does not verify
  for TLS 1.3 `CertificateVerify`. (#74, #76)
- ML-DSA in certificates (RFC 9881) and in TLS (draft-ietf-tls-mldsa).
  Chain verification accepts ML-DSA-44, -65 and -87 keys and signatures,
  with the key usage rule of RFC 9881 §5; `Certificates.read_private_key`
  reads an ML-DSA key as a seed, an expanded key or both, and refuses a
  file whose two forms disagree. TLS signs and verifies CertificateVerify
  with `mldsa44`, `mldsa65` and `mldsa87` (0x0904 to 0x0906): a server
  with an ML-DSA certificate needs no setting, and a client lists the
  schemes in `list_of_signature_schemes`, which leaves them out by
  default. New: `Context::Server#list_of_signature_schemes`, the schemes
  a server asks clients for. Every example of RFC 9881 Appendix C and
  x509-limbo's six ML-DSA cases pass; interop cells against OpenSSL 4.1.0
  run in both roles ([docs/tls.md](docs/tls.md#ml-dsa-signatures-opt-in),
  [docs/certificates.md](docs/certificates.md#ml-dsa-rfc-9881)). (#73)
- Checks: the timing-leak measurement, the Valgrind and LLVM IR secret-flow
  probes and the differential against OpenSSL 4.1.0 now run on ML-KEM-1024
  as well as ML-KEM-768, and a timing-leak measurement covers the arithmetic
  of one ML-DSA-87 signing attempt. A TLS spec alters an ML-KEM-1024
  ciphertext in flight and checks the client ends with `bad_record_mac`.
  (#72)
- ML-DSA (FIPS 204), `Beryl::Crypto::V1::MLDSA44`, `MLDSA65` and `MLDSA87`:
  key generation from a seed, hedged signing with a context string, and
  verification, written in Crystal on the design of the pq-crystals
  reference code. Every pure ML-DSA case of NIST ACVP (480) and of
  Wycheproof's verification and seeded-signing files (918) passes. Signing
  keeps the challenge of a rejected attempt secret (a fixed-work
  SampleInBall), and the Valgrind and LLVM IR secret-flow probes cover key
  generation, signing and verification. A context longer than 255 bytes
  raises the new `Beryl::Crypto::ContextTooLong`
  ([docs/crypto/module-lattice-signatures.md](docs/crypto/module-lattice-signatures.md)).
  (#71)
- TLS: the `MLKEM1024` group (codepoint 0x0202, draft-ietf-tls-mlkem),
  ML-KEM-1024 with no classical part, the group of the CNSA 2.0 profile for
  TLS. Supported on both ends and left out of the defaults: a context uses
  it when `list_of_groups` (and, on a client, `list_of_key_share_groups`)
  names it. Interop cells against OpenSSL 4.1.0 and curl 8.23.0 run in both
  roles ([docs/tls.md](docs/tls.md#ml-kem-1024-on-its-own-opt-in)). (#70)
- ML-KEM-1024 (FIPS 203), `Beryl::Crypto::V1::MLKEM1024`: key generation,
  encapsulation and decapsulation with the calls of `MLKEM768`, from one
  definition shared by both parameter sets. Every ML-KEM-1024 case of NIST
  ACVP (80) and of Wycheproof (580) passes. `MLKEM768` keeps its API and
  its bytes; the internal modules `ModuleLatticeKeyEncapsulation768::PolynomialRing`
  and `::HashFunctions` moved to `ModuleLatticeKeyEncapsulation`
  ([docs/crypto/key-encapsulation.md](docs/crypto/key-encapsulation.md#ml-kem-1024)).
  (#69)

## 0.2.8 (2026-12-05)

One TLS listener for several sites: a server chooses its certificate by the
name the client asks for (SNI) and refuses names it does not serve, and it
can choose its ALPN protocols per handshake, for example to stop taking
HTTP/2 connections under load. Both are off by default, so a server
configured as before behaves as before. A connection pool can also check
that a TLS socket holds no unread byte before it reuses the connection.

- TLS: a server chooses its certificate by the client's server_name (SNI),
  so one listener serves several certificates.
  `Context::Server#list_of_certified_keys_by_server_name` maps each name
  (lowercase, no trailing dot; matched exactly, with no wildcard expansion;
  the setter raises `ArgumentError` for any other key and keeps its own copy)
  to a `CertifiedKey`, which gives both the Certificate message and the
  CertificateVerify scheme and signature. While it has entries, a
  ClientHello that names no server or an unlisted one ends with
  `unrecognized_name` (112) before any ServerHello, unless
  `refuses_unrecognized_server_names` is set to false, which presents the
  single certificate instead. `certified_key_for_server_name` answers which
  key a name gets. A second ClientHello after a HelloRetryRequest that names
  another server than the first ends with `illegal_parameter`. The hash is
  empty by default, which keeps the single-certificate behavior unchanged.
  A ticket issued under one name never resumes under another
  ([docs/tls.md](docs/tls.md#a-certificate-per-server-name)). (#64)
- TLS: `Context::Server#alpn_protocol_chooser`, a `Proc(Array(String))?`,
  chooses the ALPN protocols each handshake selects from, in place of
  `list_of_alpn_protocols`, so a server can offer `http/1.1` alone while it
  holds as many HTTP/2 connections as it serves. It is asked once per
  handshake whose client offers ALPN (a HelloRetryRequest included); a list
  with nothing in common with the client ends with
  `no_application_protocol`, and a chooser that raises ends it with
  `internal_error`. Nil by default, which keeps the behavior
  unchanged ([docs/tls.md](docs/tls.md#choosing-alpn-per-handshake)).
  (#64)
- SECURITY.md: the latest release is supported, and security fixes ship in
  the next release (it still said Beryl had no release). (#64)
- TLS: `Socket#count_of_unread_plaintext_bytes` counts the decrypted
  application data a socket holds that no read has taken (the rest of the
  record last opened, and any `IO::Buffered` read buffer). It never reads
  or blocks, so a connection pool can close a connection whose peer sent
  more than the last exchange read instead of reusing it. Records received
  but not yet opened are not counted; `Socket#holds_unread_bytes?` counts
  them. (#66)
- TLS: `Socket#holds_unread_bytes?` is true when any byte the peer sent
  waits in the socket unread: decrypted application data, or bytes the
  record layer received from the IO and has not opened yet (a whole record
  or part of one). It never reads or blocks. A connection pool reuses a
  connection only when it is false *and* the kernel receive queue of the
  underlying socket is empty (for example `recv` with
  `MSG_PEEK | MSG_DONTWAIT` returning `EAGAIN`); together the two checks
  mean no byte of a previous response can reach the next request. This
  method never sees bytes still in the kernel
  ([docs/tls.md](docs/tls.md#reusing-a-connection)). (#66)

## 0.2.7 (2026-12-04)

Post-quantum key exchange by default, and less memory per TLS connection:
X25519MLKEM768 becomes the first TLS group (a default change, below), on new
ML-KEM-768 and SHA-3/SHAKE primitives; and an idle TLS connection keeps no
handshake stack pages or handshake-sized buffers, while each handshake flight
goes out in one write.

- **Default change:** TLS: `X25519MLKEM768` (codepoint 0x11EC, draft-ietf-tls-ecdhe-mlkem), the
  hybrid of ML-KEM-768 and X25519, is Beryl's first group. The defaults are
  now `[X25519MLKEM768, X25519, Secp256r1]`, and the client's first
  ClientHello carries shares for `X25519MLKEM768` and `X25519`, so a server
  without ML-KEM still picks X25519 in one round trip. A server takes
  `X25519MLKEM768` whenever it is the first of its groups the client lists,
  asking with a HelloRetryRequest when the client sent no share for it.
  Malformed hybrid shares end the handshake with `illegal_parameter`.
  `KeyExchange.respond` gives the server its share and the secret from the
  client's share, for every group. Interop with OpenSSL 4.1.0, curl, Go
  1.27.4, headless Chrome and Cloudflare; `bench/handshake_groups.cr` times
  handshakes by group. `Socket#group` reports `X25519MLKEM768` for a hybrid
  connection. The first ClientHello is about 1.7 KB, and a hybrid handshake
  costs about 2.3 KB more on the wire and about 75 µs more CPU than X25519
  ([docs/tls.md](docs/tls.md)). An application that wants classical groups
  only sets `list_of_groups` (and, on a client, `list_of_key_share_groups`).
  (#57)
- ML-KEM-768 (FIPS 203), `Beryl::Crypto::V1::MLKEM768`: key generation from
  random or given seeds, encapsulation, and decapsulation with implicit
  rejection; `DecapsulationKey#seed` (d ‖ z) and `Encapsulation#wipe`; the
  1,184-byte encapsulation key with the modulus check of §7.2
  and the 2,400-byte decapsulation key with the hash check of §7.3. Pure
  Crystal on the design of Go's `crypto/internal/fips140/mlkem`: Barrett
  reduction and masks, compression without division, a constant-time
  ciphertext comparison and secret selection, intermediate secrets wiped.
  Every ML-KEM-768 case of NIST ACVP (keyGen, encapsulation, decapsulation,
  both key checks: 80) and Wycheproof (575) passes; 100,000 differential
  cases against OpenSSL 4.1.0 (byte-identical keys from the same seed,
  encapsulation each way, implicit rejection) show 0 mismatches; dudect,
  Valgrind and the compiled-code check cover decapsulation and key
  generation ([docs/crypto/key-encapsulation.md](docs/crypto/key-encapsulation.md)). (#58)
- SHA3-256, SHA3-512, SHAKE128 and SHAKE256 (FIPS 202): `V1::SHA3_256` and
  `V1::SHA3_512` are `::Digest` subclasses; `V1::SHAKE128` and
  `V1::SHAKE256` absorb with `update` and read any number of bytes with
  successive `squeeze` calls (`AbsorbAfterSqueeze` once output has been
  read). One Keccak-f[1600] permutation on 64-bit lanes. Every NIST CAVP
  SHA-3 and SHAKE byte-oriented case passes (3,992, with Monte Carlo and
  variable output), and 100,000 differential cases per function against
  OpenSSL 4.1.0 show 0 mismatches. (#58)
- TLS: ephemeral private keys are wiped as soon as the shared secret exists,
  not left to the garbage collector. `KeyExchange#wipe`, and `wipe` on
  `X25519::PrivateKey`, the P-256 `PrivateKey` and
  `MLKEM768::DecapsulationKey`, zero the secret parts through calls the
  optimizer keeps. (#57, #58)
- TLS: the client's GREASE now covers signature_algorithms and
  signature_algorithms_cert as well (RFC 8701 §2), and BoGo's
  `GREASE-Client-TLS13` runs and passes. (#57)
- `Certificates::Certificate.new` gives an out-of-range explicit version its
  own reason, "a certificate version other than v1, v2 or v3"; "an explicit
  version 1" is kept for an explicit v1. The specs also cover a version
  INTEGER not in its shortest form and one longer than 8 bytes. (#59)
- TLS: the record layer gathers the records it writes and sends each
  handshake flight in one write (at `flush`), and each
  `write_application_data` call in one write with any handshake records
  gathered before it (one write per largest record for longer data). Before,
  each record, and a plaintext record's header and body, were separate
  writes; Crystal sockets are unbuffered, so with `TCP_NODELAY` each was its
  own TCP segment (a 5-byte ServerHello header went out alone). A full
  handshake and one exchange now take 3 server writes instead of 9. (#61)
- TLS: over a socket, a connection's handshake runs in a fiber of its own
  while the connection's fiber waits on the handshake deadline. The key
  exchange and signature reach deep into the stack, and a fiber's stack pages
  stay resident while it lives; the handshake fiber ends with the handshake,
  so an idle connection no longer keeps them. Before it ends, the handshake
  fiber gives the stack pages it touched below its frame back to the kernel
  (`MADV_DONTNEED`, Linux): Crystal keeps a finished fiber's stack, touched
  pages and all, for the next fiber it starts, often the next connection's. (#61)
- TLS: once the handshake ends, a connection lets go of the buffers sized
  for it (the gathered flight, the ClientHello's read-ahead); the next record
  sizes them again. (#61)

## 0.2.6 (2026-12-04)

`TLS::Socket#close_write`, a certificate parsing fix, and the lowest Crystal
the whole spec suite passes on, so Amber and Grant can depend on Beryl as a
shard.

- `crystal:` in shard.yml is now `">= 1.19.0"` (it was `">= 1.21.0"`), with
  no source change. CI runs the type checks, the quick suite and the slow
  vectors on Crystal 1.19.0, installed from its release tarball and checked
  by sha256, beside the existing 1.21.0 jobs. (#56)
- `Certificates::Certificate.new` raises `MalformedCertificate` for an
  explicit version INTEGER outside v2 and v3 that does not fit in 32 bits;
  it raised `OverflowError`, which callers rescuing the shard's errors did
  not catch. The DER fuzzer found it (CI run 47295558693). (#56)
- `Beryl::TLS::Socket#close_write` ends this side of a connection and keeps the
  other open (RFC 8446 §6.1): it sends what was written, then close_notify,
  then shuts down the write side of the socket below. The peer reads every
  record and then the end of the stream, and this side goes on reading what
  the peer still sends, so closing a connection the peer is still writing to
  no longer turns into a reset that discards records it has not read. A
  write after it raises `IO::Error`; `#write_closed?` reports it. (#55)

## 0.2.5 (2026-11-28)

MD5 at OpenSSL's speed or better on AMD Zen.

- MD5 on x86-64 holds each step's early sum behind an empty `asm` barrier, so
  the step's last addition stays a two-operand `add` instead of a
  three-operand `lea`, which takes two cycles on Zen. The barrier emits no
  instruction and changes nothing on AArch64. At 1 MiB against OpenSSL, MD5
  went from 0.86 to 1.06 times its speed on EPYC 7763 (Zen 3) and from 0.87
  to 1.06 on EPYC 9V45 (Zen 5); Xeon 6975P-C was already there and measures
  1.05 to 1.06. (#50)

## 0.2.4 (2026-11-28)

Speed on x86-64: AES-GCM, ChaCha20-Poly1305, SHA-512, RSA and P-256 on the processor's vector and wide-multiply instructions, chosen at run time; X25519 and Ed25519 on a four-word field on x86-64 and AArch64; TCP_NODELAY on accepted sockets; and one contract change: a failed `decrypt(..., into:)` now zeroes the buffer.

- x86-64 finds AVX2, AVX-512, AVX-512 IFMA, VAES, VPCLMULQDQ and MULX/ADX at
  run time (CPUID leaf 7 and XCR0), and each algorithm below picks its path
  from them. `-Dberyl_without_avx2`, `-Dberyl_without_avx512` and
  `-Dberyl_without_mulx` force the narrower paths. (#39)
- RSA on x86-64: MULX/ADCX/ADOX Montgomery multiplication and squaring with
  AVX2 constant-time table selection; with AVX-512 IFMA, both CRT
  exponentiations run side by side for signing and decryption (2048, 3072 and
  4096 bits) with a dedicated squaring. Secret exponents keep the 5-bit fixed
  window with masked table reads. (#43, #45)
- ChaCha20-Poly1305 on x86-64: AVX2 (8 blocks a pass) and AVX-512 (16 blocks
  a pass) keystream and vector Poly1305, at least OpenSSL 3.0.13's speed on
  every ubuntu-24.04 x86-64 runner model; SSE stays the fallback. (#44)
- SHA-384, SHA-512 and SHA-512/256 (and HMAC over them) on x86-64: an AVX2
  message schedule of two blocks at once and BMI2 rounds, with AVX-512
  rotations where present. (#41)
- AES-GCM opens messages under 240 bytes in one counter-mode call, as the
  short seal does. (#47)
- `Beryl::TLS::Server` sets `TCP_NODELAY` on every `TCPSocket` it accepts;
  `Server#tcp_nodelay = false` keeps Nagle on. Each WebSocket message goes
  out as one record in one write, and with Nagle on, a small write waited
  for the ACK of the one before it. On Linux, where the peer delays its ACK
  up to 40 ms, a game relay writing about 34 small messages a second per
  socket went from 38.7 ms to 3.6 ms p95 per message with the option set.
- **Contract change:** a failed `decrypt(..., into:)` now overwrites the
  whole `into:` buffer with zeros, for every AEAD, at every length and on
  every path; it used to leave the buffer untouched. `decrypt` without
  `into:` still returns `nil`. The reason is speed: AES-GCM on x86-64 with
  AVX-512 now decrypts while it hashes, in one pass, as OpenSSL does, so it
  writes the buffer before the verdict; every path zeroes on failure so
  that callers see one rule (Go's `crypto/cipher` GCM `Open` does the
  same). Beryl's TLS record layer opens into its own buffer and never read
  it after a failure.
- AES-GCM on x86-64 runs on VAES and VPCLMULQDQ: 512-bit registers with
  AVX-512 (sealing and opening stitched in one loop), 256-bit registers
  without (AMD Zen 3); AES-NI and `pclmulqdq` stay the fallback.
- X25519 runs on four 64-bit words (fiat-crypto's `curve25519_solinas_64`,
  products reduced modulo 2^256 - 38), in assembly on x86-64 (`mulx`/`adx`,
  else `mulq`) and AArch64, each x86-64 ladder step one statement; the
  randomized starting point stays. Against OpenSSL 3.0.13 on Linux, X25519
  key agreement went from 0.87 to 1.06 times its speed on Xeon 6975P-C,
  from 0.74 to 1.04 on EPYC 7763 and from 0.90 to 1.27 on Linux in Colima
  on M4; 1.23 on macOS against OpenSSL 4.1.0.
- Ed25519 verification uses ref10's double-scalar method with wider windows
  on the same field: 2.2 to 2.8 times OpenSSL's speed on Linux (from 0.855
  in Colima at 0.2.3), 3.48 on macOS.
- P-256 on x86-64: `mulx`/`adcx`/`adox` field multiplication reducing after
  each row, assembly addition, subtraction and halving, AVX2 table
  selection, and the point doubling, addition and window steps each as one
  assembly statement. P-256 ECDH went from 0.80 to 1.11 times OpenSSL's
  speed on Xeon 6975P-C and from 0.65 to 0.99 on EPYC 7763; it is 1.05 on
  EPYC 9V74; at #42, before the follow-up below, it was still behind on
  EPYC 9V45 (0.87) and Xeon Platinum 8573C (0.96). P-256 verification is 1.05 to 1.19 on every x86-64 model measured.
- P-256 ECDH on x86-64: the window loop runs one copy of the point
  doubling, never inlined, instead of five unrolled copies; the `mulx`
  multiplication and squaring take fewer instructions; the doubling's and
  addition's steps are ordered so that a result passes to the next step in
  registers, and scratch results no later step reads are not stored.
  Against OpenSSL 3.0.13, ECDH went from 0.870 to 1.10 times its speed on
  EPYC 9V45 (Zen 5), from 0.96 to 1.11 on Xeon Platinum 8573C and from
  0.99 to 1.037 on EPYC 7763 (Zen 3).

## 0.2.3 (2026-11-25)

Client certificates (mutual TLS) in both directions.

- A TLS server can ask for client certificates (mutual TLS), off by default.
  `Context::Server#client_verify_mode=` takes `ClientVerifyMode::None`,
  `Optional` (request; verify a chain when one is sent) or `Required` (an
  empty Certificate fails with `certificate_required`); `verify_mode =
  VerifyMode::Peer` maps to `Required`, as OpenSSL's server context takes it.
  Client chains are verified to `client_ca_certificates=` (PEM) or
  `client_trust_store=` by the new `ClientCertificateVerifier` (B4's
  `ChainVerification` with purpose `clientAuth`, digitalSignature key usage,
  no name check); `client_certificate_verifier=` replaces it. The
  CertificateRequest lists the schemes Beryl verifies and the trust store's
  root names (`largest_certificate_authorities_bytesize`, 16 KiB). The
  client's CertificateVerify is checked with the client context string over
  the transcript, and a bad signature ends the handshake with
  `decrypt_error`.
- `Socket::Server#peer_certificate` returns the client's leaf (nil when none
  was asked for or sent), and `#list_of_peer_certificates` (alias
  `#peer_certificate_chain`) the chain.
- Session tickets record the client's chain (ticket format 2; a format 1
  ticket gets a full handshake), so a resumed connection keeps its client
  identity. A server that asks for certificates verifies the chain again on
  resumption, and one that requires a certificate resumes only a session
  that had one.
- BoGo: the shim runs server `-verify-peer`, `-require-any-client-certificate`,
  `-verify-fail`, `-expect-peer-cert-file`, `-expect-verify-result` and an
  empty `-use-client-ca-list`; the TLS 1.3 server client-certificate tests
  run and pass. tlsfuzzer runs `test-tls13-certificate-request.py`,
  `test-tls13-certificate-verify.py`,
  `test-tls13-ecdsa-in-certificate-verify.py` and
  `test-tls13-eddsa-in-certificate-verify.py`. The interop matrix adds
  OpenSSL s_client and the Go client presenting client certificates to the
  example server, which now takes `--client-verify`, `--client-ca` and
  `--any-client-chain`.
- TLS client certificates (mutual TLS), client side. `Context::Client`
  gains `certificate_chain=` (PEM chain, leaf first), `private_key=`
  (PKCS #8, SEC 1 or PKCS #1), `certified_key=` and `certified_key?`, shaped
  like `OpenSSL::SSL::Context`. On a CertificateRequest the client picks the
  first signature scheme its key signs (P-256, RSA-PSS, Ed25519) that the
  request lists, and sends its chain and a CertificateVerify signed with the
  client context string (RFC 9846 §4.4.3) before its Finished. With no
  certificate, or no scheme in common, it sends an empty Certificate as
  before. A chain set without its key, or a key without its chain, raises
  `TLS::Error` naming the missing half. certificate_authorities is now
  parsed (an empty or malformed list is a decode_error) and otherwise read
  as information only.
- BoGo: as a client the shim configures its certificate from `-cert-file`
  and `-key-file`, treats `-use-old-client-cert-callback` as neutral, and
  runs `-verify-fail`, `-expect-verify-result`, `-expect-peer-cert-file`
  and `-require-any-client-certificate` the way BoringSSL's shim does (its
  verify callback accepts any chain unless `-verify-fail`; the
  CertificateVerify signature is always checked). The client-side TLS 1.3
  ClientAuth, CertificateAuthorities, SignatureAlgorithms and
  CertificateVerification tests now run and pass (727 passed, up from 631);
  the TLS 1.2 variants they uncovered are disabled with the TLS 1.2 reason,
  and six TLS 1.3 SignDefault tests where BoringSSL aborts but Beryl sends
  an empty Certificate are disabled with that reason.
- Interop: `examples/https_client.cr` takes `--certificate-chain` and
  `--private-key`; the matrix presents P-256, RSA and Ed25519 client
  certificates to `openssl s_server -Verify 1` and to a Go server with
  `tls.RequireAndVerifyClientCert` (`go_peer server -client-ca`), each of
  which reports the verified subject.

## 0.2.2 (2026-11-25)

Memory and polish for HTTPS servers: a `--tls` Amber app under 32 keep-alive
connections peaks at 15.8 to 19.6 MiB, down from 17.6 to 25.2 MiB on 0.2.1.

- A TLS socket keeps about 8 KiB per connection instead of about 103 KiB.
  The record layer reads ahead into its own buffer, sized to the first record
  and doubled only when a larger record arrives, up to the record limits; it
  turns off read buffering on the `IO::Buffered` beneath it. `TLS::Socket`
  reads straight from the opened record, so `IO::Buffered` allocates no read
  buffer, and writes gather in a small growable buffer sealed at `flush`, when
  a record fills, or at `close`. `flush_on_newline` is honored. Handshake
  reassembly storage is released once no message is waiting, and a server
  socket wipes its resumption master secret when the handshake ends (#34).
- `TLS::RecordProtection#wipe` now also zeroes the AEAD's key material:
  AES-GCM's expanded round keys and GHASH key state (H to H^8 on the
  processor instructions), and the ChaCha20-Poly1305 key. Every
  `AuthenticatedEncryption` gains `wipe` and `is_wiped?`; once wiped, every
  encryption, decryption and tag check raises `Crypto::KeyWiped`. The check
  is one branch on public state at each call, outside the per-block loops.
- A certificate signed with SHA-1 (sha1WithRSAEncryption, ecdsa-with-SHA1,
  dsa-with-SHA1) or MD5 is refused by its algorithm identifier, before any
  signature check, with a message that names the hash: "the certificate for
  CN=... is signed with SHA-1, which Beryl refuses (RFC 9155)". The new
  `FailureReason::SignatureAlgorithmRefused` maps to the bad_certificate
  alert in TLS. A SHA-1 CertificateVerify scheme, should one be configured,
  raises with illegal_parameter and the same wording.
- `scripts/fetch_vectors.rb` accepts manifest entries of kind `generated`:
  fixtures made by a script in this repository, committed and pinned by
  sha256 rather than downloaded. The first is
  `spec/vectors/beryl/sha1_signed_chains.pem`, from
  `scripts/generate_sha1_signed_chains.sh` (OpenSSL 4.1.0 pinned by version
  and binary sha256).

## 0.2.1 (2026-11-25)

For the Amber stack's Beryl adoption release: connection pools and private
database CAs.

- Certificate verification accepts a leaf or intermediate without an
  authority key identifier: the issuer is found by name and tried by
  signature, as Go's crypto/x509 and OpenSSL do, so private CAs for
  PostgreSQL and MySQL that omit the extension verify. The path-building
  limits still apply. x509-limbo: `rfc5280::aki::leaf-missing-aki` and
  `rfc5280::aki::intermediate-missing-aki` are now listed as departures,
  with the reason; every other case still matches.
- On macOS, `TrustStore.system` joins the pinned Mozilla roots to
  `/etc/ssl/cert.pem`, unless `SSL_CERT_FILE` is set. The file trails the
  keychain the system actually trusts: macOS 27.2.1's copy lacks SSL.com TLS
  ECC Root CA 2022 and AAA Certificate Services, so clients that use the
  system store (HTTP::Client on Beryl, Grant's PostgreSQL driver,
  crystal-mysql) refused www.example.com. Linux bundles are read as before.
- `TLS::Socket#closed?` answers whether `close` was called, as
  `OpenSSL::SSL::Socket#closed?` does, and `close` is idempotent. Reads and
  writes after `close` raise `IO::Error` ("Closed stream"), so database pools
  and `HTTP::Client` see a closed TLS connection the way they see any other.

## 0.2.0 (2026-11-24)

TLS 1.3, client and server, in pure Crystal. A program that serves or
fetches HTTPS through Beryl links no OpenSSL. TLS 1.3 is the only version
Beryl speaks.

- **TLS 1.3** (#21 to #25): the key schedule and transcript hash, the record
  layer, the client and server state machines, `Beryl::TLS::Context`,
  `Socket` and `Server` shaped like `OpenSSL::SSL`, session tickets and PSK
  resumption (`psk_dhe_ke` only), HelloRetryRequest, ALPN, SNI, KeyUpdate,
  `record_size_limit`, GREASE, and certificate verification through
  `Beryl::Certificates` with name and IP checks against the Mozilla roots
  or a trust store of the program's choosing. Gates: RFC 8448 traces byte
  for byte, BoGo (every applicable TLS 1.3 test), tlsfuzzer's TLS 1.3
  scripts, interop with OpenSSL 4.1.0, curl 8.23.0 and Go 1.27.4 in both
  roles, and a handshake fuzzer, all in CI. Guide: `docs/tls.md`.
- **Security review follow-ups** (#26), from the independent review of the
  TLS code (M4, L1, L2, L3, L5, L6, L8):
  - Handshakes wipe every secret they derive in an `ensure`, including on
    failure; connections wipe the traffic, exporter and resumption master
    secrets and the record IVs at close and after a failure (M4).
  - A plaintext alert read while keys are installed raises
    `UnauthenticatedAlert` instead of passing as the peer's alert (L1).
  - Duplicate extensions and key shares are found with sets, so a
    ClientHello of many entries is checked in linear time (L2).
  - change_cipher_spec is refused before the first ClientHello and between
    the fragments of a handshake message (L3).
  - A ticket issued in the future is never resumed (L5).
  - A client ticket records the certificate verifier of its connection and
    is offered only by a context with the same verifier (L6).
  - A sending key moves on with an automatic KeyUpdate after
    `Limits#largest_record_count_per_key` records (16,777,216 by default);
    `Context::Server#session_ticket_count=` accepts 0 to 16 (L8).
  - The client sends its own `record_size_limit` (RFC 8449) and the server
    answers with its own; both come from `Limits#record_size_limit` and
    are enforced on what each end reads once both sent one.
- **HTTP::Server seam** (#27): sockets accepted by `Beryl::TLS::Server`
  raise TLS failures from reads and writes as `ConnectionFailed < IO::Error`,
  so `HTTP::Server#bind(Beryl::TLS::Server.new(tcp_server, context))` ends a
  client whose handshake fails without an unhandled exception
  (`Socket#is_raising_io_errors=`).
- **Record layer speed (F4, first step)** (#30): each connection reuses its
  record buffers (grown to the largest record seen) instead of allocating
  two per record read and two per record written. On an Amber app over
  HTTPS (wrk, 32 connections, M1 Max) this took requests per second from
  about 65,000 to 79,000 on a small page, ahead of the same app on OpenSSL
  (71,000).
- **System trust store** (#28): `TrustStore.system` reads `SSL_CERT_FILE`,
  as OpenSSL and Go do.
- `Beryl::VERSION` reads 0.2.0.
  - Handshakes wipe every secret they derive in an `ensure`, including on
    failure; connections wipe the traffic, exporter and resumption master
    secrets and the record IVs at close and after a failure (M4).
  - A plaintext alert read while keys are installed raises
    `UnauthenticatedAlert` instead of passing as the peer's alert (L1).
  - Duplicate extensions and key shares are found with sets, so a
    ClientHello of many entries is checked in linear time (L2).
  - change_cipher_spec is refused before the first ClientHello and between
    the fragments of a handshake message (L3).
  - A ticket issued in the future is never resumed (L5).
  - A client ticket records the certificate verifier of its connection and
    is offered only by a context with the same verifier (L6).
  - A sending key moves on with an automatic KeyUpdate after
    `Limits#largest_record_count_per_key` records (16,777,216 by default);
    `Context::Server#session_ticket_count=` accepts 0 to 16 (L8).
  - The client sends its own `record_size_limit` (RFC 8449) and the server
    answers with its own; both come from `Limits#record_size_limit` and
    are enforced on what each end reads once both sent one.
- **HTTP::Server seam** (#27): sockets accepted by `Beryl::TLS::Server`
  raise TLS failures from reads and writes as `ConnectionFailed < IO::Error`,
  so `HTTP::Server#bind(Beryl::TLS::Server.new(tcp_server, context))` ends a
  client whose handshake fails without an unhandled exception
  (`Socket#is_raising_io_errors=`).
- `Beryl::VERSION` reads 0.2.0.

## 0.1.0 (2026-11-24)

The first release: cryptography for Amber V2 in pure Crystal. A program
that uses Beryl links no OpenSSL. TLS is not in this release.

- **Hashes and MACs** (#1): SHA-224, SHA-256, SHA-384, SHA-512,
  SHA-512/256, HMAC and HKDF; MD5, SHA-1 and PBKDF2 for existing formats.
  On the processor's SHA instructions where it has them (#3).
- **Ciphers and AEADs** (#2): XChaCha20-Poly1305, ChaCha20-Poly1305 and
  AES-GCM; AES-CBC for existing formats. On the processor's cipher
  instructions where it has them (#4).
- **Public key** (#6, #7): X25519, Ed25519, P-256 ECDSA (RFC 6979 nonces)
  and ECDH, P-384 ECDSA verification, and RSA (PKCS #1 v1.5 and PSS
  signatures, OAEP encryption, 2,048 to 4,096-bit private keys). Field
  arithmetic follows fiat-crypto's output, with assembly on arm64 and
  x86-64 (#11, #13, #14, #15).
- **Certificates** (#10): X.509 parsing and path validation
  (`Beryl::Certificates.verify_server_chain`).
- **Timing:** on Arm every operation on a secret runs with Data Independent
  Timing on (#9); on x86-64 the curve multiplications take fresh operands
  in every window, gated by a two-of-three timing check in CI (#18).
- **One API that picks the algorithm:** `Beryl::Crypto` uses the algorithm
  Beryl recommends today, `Beryl::Crypto::V1` names each one, and
  `Beryl::Crypto::Compatibility` holds the old ones existing formats need.
- **Vendoring:** rooted `::Beryl::` references move under the host's
  namespace when Beryl is vendored (#5).
- Speed against OpenSSL, measured per operation, is in the README and
  `docs/` (#8, #12, #17).
- `Beryl::VERSION` reads 0.1.0.
