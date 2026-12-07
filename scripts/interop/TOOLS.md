# Interop peers

`install_tools.rb` installs each peer at the exact version below and checks the download's sha256 before unpacking it. A mismatch stops the run before anything is built. `run_matrix.rb` then runs every cell against Beryl's example server and client (`examples/`).

| Tool | Version | Source | sha256 | Where the hash comes from |
|---|---|---|---|---|
| OpenSSL | 4.1.0 | `https://github.com/openssl/openssl/releases/download/openssl-4.1.0/openssl-4.1.0.tar.gz` | `50c17baf54cb008f6ce42d50deb4b28050a1aad711636cabd4b241c7e90cc2fd` | the release's published `.sha256`, equal to GitHub's asset digest |
| curl | 8.23.0 (built against the OpenSSL above) | `https://curl.se/download/curl-8.23.0.tar.xz` | `8dadd7d2536a314f982ad05a651b713f426bf7d02cc2c76cffb9796f2218e6c5` | recorded at the first download on 2026-11-24; curl signs its tarballs with GPG and publishes no sha256 file |
| Go | 1.27.4, linux-amd64 | `https://go.dev/dl/go1.27.4.linux-amd64.tar.gz` | `7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840` | go.dev/dl's published checksum |
| Go | 1.27.4, linux-arm64 | `https://go.dev/dl/go1.27.4.linux-arm64.tar.gz` | `3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92` | go.dev/dl's published checksum |
| Go | 1.27.4, darwin-arm64 | `https://go.dev/dl/go1.27.4.darwin-arm64.tar.gz` | `91a44a2b8a716600ad94a4f143e156116620db8828086a6e3602291be9bd0bb4` | go.dev/dl's published checksum |

The Go peer (`go_peer/`) uses only Go's standard library, so it has no module downloads to pin.

## Run

```sh
/usr/bin/ruby scripts/interop/install_tools.rb /tmp/interop-tools
/usr/bin/ruby scripts/interop/run_matrix.rb /tmp/interop-tools --report interop-report.md
```

The matrix exits 1 when any cell fails. CI runs both steps in the `tls-interop` job and keeps no artifacts.

## Cells

Each line lists one group of cells; a cell passes when its output shows the negotiated parameters and the response body.

- **OpenSSL `s_client` to the Beryl server:** each of the three suites; P-256, RSA and Ed25519 leaves; a secp256r1 key share; HelloRetryRequest to secp256r1; ALPN; resumption with a ticket; KeyUpdate with an update requested. In the KeyUpdate cell, `-msg` output must show the KeyUpdate in both directions.
- **curl to the Beryl server:** each suite; each group; ALPN with an Ed25519 leaf.
- **Go client to the Beryl server:** each leaf type with Go's default groups; HelloRetryRequest to secp256r1; ChaCha20-Poly1305 chosen by Beryl; ALPN with resumption.
- **Beryl client to OpenSSL `s_server`:** each suite; each leaf type; HelloRetryRequest to secp256r1; ALPN; resumption; KeyUpdate.
- **Beryl client to the Go server:** each leaf type; HelloRetryRequest to secp256r1; each suite; ALPN with resumption and KeyUpdate.
- **X25519MLKEM768:** `s_client -groups X25519MLKEM768` and with OpenSSL's default groups, both showing `Negotiated TLS1.3 group: X25519MLKEM768` and the example server's own `tls:` line; `s_client -groups X25519:X25519MLKEM768`, which Beryl answers with a HelloRetryRequest for the hybrid; a server without the hybrid picking X25519; curl `--curves X25519MLKEM768`; the Go client with the hybrid alone and against a server without it. The Beryl client against `s_server -groups X25519MLKEM768`, OpenSSL's default groups, `s_server -groups x25519` (X25519 from the client's second share) and, with a hybrid-only share, a HelloRetryRequest to X25519; the same against Go.
- **MLKEM1024:** `s_client -groups MLKEM1024 -ciphersuites TLS_AES_256_GCM_SHA384` against a Beryl server that lists MLKEM1024 alone; `s_client -groups X25519:MLKEM1024`, which Beryl answers with a HelloRetryRequest for MLKEM1024; curl `--curves MLKEM1024`. The Beryl client against `s_server -groups MLKEM1024`, with that suite, and with an X25519 share that OpenSSL answers with a HelloRetryRequest.
- **ML-DSA:** a second root with an ML-DSA-87 key and a leaf of each parameter set, all made by OpenSSL. `s_client -sigalgs mldsaNN` against a Beryl server holding each leaf, showing `Peer signature type: mldsaNN` and a verified chain; the Beryl client, listing the schemes, against `s_server` holding each leaf; both ends with their default schemes against an ML-DSA-87 key, ending in `handshake_failure`; MLKEM1024 with TLS_AES_256_GCM_SHA384 and mldsa87 in both roles; an ML-DSA-87 client certificate in both roles.
- **CNSA 2.0 profile:** a Beryl server with `--cnsa-2-profile` against `s_client` offering exactly the profile's values; against `s_client` with its default groups (which leave MLKEM1024 out), another group, another suite or other signature schemes alone, each ending in `handshake_failure`. A Beryl client with `--cnsa-2-profile` against `s_server -groups MLKEM1024` with an ML-DSA-87 chain, and against an ML-DSA-65 leaf and a P-256 chain, each ending in `handshake_failure`. The chain rule (an ML-DSA-87 leaf that OpenSSL issued under the P-256 root): OpenSSL withholds such a chain itself in both roles (`s_server` answers `handshake_failure`, `s_client` sends no certificate and gets `certificate_required`), so two further cells present the same OpenSSL-made chains from a Beryl peer that is not held to the profile, and the profile end answers `unsupported_certificate`. Client certificates under the profile in both roles (`cnsa_2_profile=met` on both ends), a profile client without a certificate ending the handshake itself on `-Verify 1`, and the two settings the switch refuses outright (`--insecure`, `--any-client-chain`).
- **Opt-in:** `--chrome PATH` runs that Google Chrome with `--headless=new`, a throwaway `--user-data-dir` and `--ignore-certificate-errors-spki-list` set to the leaf's SPKI hash, loading `https://localhost:PORT/`; it passes when the example server logs `X25519MLKEM768` for Chrome's request. `--cloudflare` fetches `https://cloudflare.com/cdn-cgi/trace` and `https://pq.cloudflareresearch.com/cdn-cgi/trace` with the example client; each passes on `kex=X25519MLKEM768` in the page and `X25519MLKEM768` on the client's socket. Every request the matrix sends off the machine carries the User-Agent `AgentC-Consulting-research/1.0 (+https://agentc.consulting; agent_c@agentc.consulting)`.

Updating a pin means changing the version, URL and sha256 together in `install_tools.rb` and in this table, from the publisher's own checksum where one exists.
