# Security policy

Beryl is cryptography and certificate verification for Amber apps. A way to
learn a secret from Beryl (from its timing, its memory accesses, its error
messages or its output), to forge or alter something Beryl accepts, to get a
certificate chain verified that should fail, or to crash or stall one of its
readers is a security bug, and we want to hear about it.

## Reporting a vulnerability

Report it privately through
[GitHub's private vulnerability reporting](https://github.com/amberframework/beryl/security/advisories/new)
(the **Report a vulnerability** button on the Security tab), or email
agent_c@agentc.consulting with "Beryl security" in the subject.

Please include the Beryl commit, the processor and operating system (the
code path differs on Apple Silicon, Linux AArch64, x86-64 and with the
`-Dberyl_portable_*` flags), and the smallest input or program that shows the
problem. A failing spec, a mismatch from one of the differentials, or a timing
run with its |t| value is ideal.

We confirm each report, keep you posted while we fix it, fix it in private,
and publish an advisory after the fix is released. We credit you in the
advisory unless you would rather stay anonymous.

## Supported versions

The latest release is supported. Security fixes land on `main` and ship in
the next release ([CHANGELOG.md](CHANGELOG.md)).

## What Beryl checks in CI

- Published vectors (NIST CAVP, ACVP, the RFCs), Wycheproof and x509-limbo.
- A differential against OpenSSL on random and altered inputs for the ciphers,
  curves, RSA, SHA-3, SHAKE, ML-KEM and certificates (the hashes and MACs on
  request).
- Constant time three ways: timing statistics after dudect, a Valgrind
  run with every secret marked undefined, and a taint check of the
  compiled LLVM IR.
- A DER fuzzer over every certificate reader, and a TLS handshake fuzzer,
  OpenSSL/curl/Go interoperability matrix, BoringSSL BoGo and tlsfuzzer.
- A probe that fails if the library links libssl or libcrypto.

Every push to `main`, every manual workflow dispatch, every pull request from a
release branch (`release/*` or `release-*`), and every change to shared core or
unmapped paths runs the complete suite above (with the hash and MAC
differential on request). Other pull requests run every check affected by their
changed paths (`scripts/ci_changes.rb`), and fall back to the complete suite if
path selection fails.

Each guide in [docs/](docs/) lists its gates and how to run them.
