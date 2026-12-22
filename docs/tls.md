# TLS 1.3

`Beryl::TLS` is a TLS 1.3 client and server (RFC 9846, the revision of RFC 8446) written in Crystal on Beryl's own cryptography. It links no OpenSSL. It is opt-in until its gates pass for default use (see the plan's GATES row); TLS 1.2 is milestone B6.

## Use

```crystal
require "beryl"

# Client: verifies the chain to the Mozilla roots and the name.
tcp = TCPSocket.new("example.com", 443)
tls = Beryl::TLS::Socket::Client.new(tcp, hostname: "example.com", sync_close: true)
tls << "GET / HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
tls.flush
puts tls.gets_to_end

# Server: behind HTTP::Server on stock Crystal.
context = Beryl::TLS::Context::Server.new
context.certificate_chain = "chain.pem" # leaf first
context.private_key = "server.key"      # P-256, RSA 2,048 to 4,096 bits, Ed25519 or ML-DSA
context.alpn_protocols = ["http/1.1"]
server = HTTP::Server.new { |http_context| http_context.response.print "hello" }
server.bind(Beryl::TLS::Server.new(TCPServer.new("0.0.0.0", 8443), context))
server.listen
```

`examples/https_server.cr` and `examples/https_client.cr` are complete programs.

## What it speaks

| | Offered and accepted, in order |
|---|---|
| Suites | `TLS_AES_128_GCM_SHA256`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_256_GCM_SHA384` |
| Groups | `X25519MLKEM768`, `x25519`, `secp256r1`, `secp384r1` (the client sends shares for `X25519MLKEM768` and `x25519`; the server takes `X25519MLKEM768` whenever the client lists it, and otherwise asks for a group it has no share for with HelloRetryRequest; `secp384r1` is listed last, for a peer that takes nothing else; see [Post-quantum key exchange](#post-quantum-key-exchange)) |
| CertificateVerify | `ecdsa_secp256r1_sha256`, `rsa_pss_rsae_sha256/384/512`, `ed25519`, `ecdsa_secp384r1_sha384`; and `mldsa44`, `mldsa65`, `mldsa87` when a context lists them (see [ML-DSA signatures](#ml-dsa-signatures-opt-in)) |
| Certificates | the above plus `rsa_pkcs1_sha256/384/512` and ML-DSA signatures inside the chain (B4) |
| Extensions | SNI, ALPN, supported groups and versions, key share, signature algorithms (and `_cert`), PSK modes (`psk_dhe_ke` only), pre-shared key, cookie, record size limit (sent by the client with its own limit, answered by the server with its own), GREASE (sent by the client in its suites, extensions, groups, key shares, versions and signature algorithms; ignored by the server) |
| Resumption | session tickets sealed with XChaCha20-Poly1305 under the server's ticket key; every resumption runs a fresh key exchange; the client uses each ticket once |
| Client certificates (server) | off by default; `Context::Server#client_verify_mode=` `Optional` or `Required` sends a CertificateRequest and verifies the client's chain (`clientAuth`) and CertificateVerify; see below |
| Client certificates (client) | sent when the server asks and `Context::Client#certificate_chain=` with `private_key=` (or `certified_key=`) is set; signed with the first scheme the key supports that the CertificateRequest lists; otherwise an empty Certificate; see below |
| Never | 0-RTT data (a server skips refused early data within a budget), renegotiation, compression, TLS 1.2 or older, RSA key exchange, SHA-1 or MD5 signatures, `psk_ke` |

## Post-quantum key exchange

`X25519MLKEM768` (codepoint `0x11EC`, draft-ietf-tls-ecdhe-mlkem) combines ML-KEM-768 (FIPS 203) with X25519, so a recorded connection stays private unless both are broken: a future quantum computer breaks X25519 but not ML-KEM, and a flaw found in the newer ML-KEM still leaves X25519. It is the group Chrome, Firefox, Cloudflare and OpenSSL 3.5+ offer first, and Beryl's first group on both sides.

| Value | Contents, in order | Size |
|---|---|---|
| Client share | ML-KEM-768 encapsulation key, X25519 public key | 1,184 + 32 = 1,216 bytes |
| Server share | ML-KEM-768 ciphertext, X25519 public key | 1,088 + 32 = 1,120 bytes |
| Shared secret (the key schedule's (EC)DHE input) | ML-KEM shared secret, X25519 shared secret | 32 + 32 = 64 bytes |

- A share of the wrong size, an encapsulation key that fails the FIPS 203 §7.2 modulus check, or an X25519 key of small order ends the handshake with `illegal_parameter`. A ciphertext of the right size always decapsulates: ML-KEM's implicit rejection turns a tampered one into a secret the server does not hold, so the client cannot open the server's encrypted flight (`bad_record_mac`).
- The server answers the client's share with `KeyExchange.respond`, which returns its share and the secret together: for a KEM the server's share is the encapsulation to the client's key, and for (EC)DHE a fresh key of its own.
- The client's first ClientHello carries shares for `X25519MLKEM768` and `x25519`, as Chrome's does (about 1.7 KB, one record, far below the 64 KiB handshake message limit). A server without ML-KEM picks `x25519` with no extra round trip.
- The server goes by its own order, `[X25519MLKEM768, X25519, Secp256r1, Secp384r1]` by default. When the first of its groups that the client lists is `X25519MLKEM768`, it takes it, asking for a share with HelloRetryRequest if the client sent none. Otherwise it takes the first of its groups the client sent a share for, and asks with HelloRetryRequest only when there is none.
- A client that sends only an `X25519MLKEM768` share to a server without it receives a HelloRetryRequest for `x25519`, and its second ClientHello completes.
- Ephemeral private keys are wiped once the shared secret exists (plan §4): `KeyExchange#wipe` zeroes the ML-KEM secret vector and implicit-rejection seed and the X25519, P-256 or P-384 scalar. The server wipes its key before `KeyExchange.respond` returns; the client wipes every share's key after it reads the ServerHello, the first shares' keys when a HelloRetryRequest replaces them, and any left when a handshake fails. If one half of the hybrid secret fails, the other half is wiped too.
- A server that takes `secp384r1` alone (some servers built on OpenSSL or for FIPS profiles do) asks the default client for it with HelloRetryRequest; the client's second ClientHello carries one 97-byte `secp384r1` share (0x04, then X and Y of 48 bytes each). A share of another length or form, the point at infinity, a point off the curve or a coordinate not below p ends the handshake with `illegal_parameter`, on either side.
- `Socket#group` reports `X25519MLKEM768` for a hybrid connection. An application that wants classical groups only sets `list_of_groups` (and, on a client, `list_of_key_share_groups`).
- Each connection whose handshake did not negotiate a post-quantum group (`X25519MLKEM768` or `MLKEM1024`) logs one warning to the `beryl.tls` source, from each end: `TLS client connection to example.com negotiated Secp384r1, not the hybrid post-quantum key exchange X25519MLKEM768: traffic recorded now is open to a future quantum computer`. The connection goes ahead; the line tells the operator which peers lack the hybrid. A server name longer than 253 bytes (RFC 1035 §2.3.4), which a client may send in SNI, is cut there and marked with `...`.

Handshake time, Beryl to Beryl over loopback, both ends in one process (`bench/handshake_groups.cr`, release build, median of 200 handshakes each, P-256 certificate, no resumption):

| Case | Negotiated | Median | 10th percentile | 90th percentile |
|---|---|---|---|---|
| Hybrid to hybrid (defaults on both ends) | X25519MLKEM768 | 566 µs | 515 µs | 739 µs |
| Both shares to an X25519-only server | X25519 | 491 µs | 447 µs | 719 µs |
| Hybrid share only to an X25519-only server, HelloRetryRequest | X25519 | 527 µs | 467 µs | 753 µs |
| Defaults to a secp384r1-only server, HelloRetryRequest | secp384r1 | 1,037 µs | 956 µs | 1,409 µs |

Apple M1 Max, the quietest of three runs; the machine was shared with other work, and the two busier runs measured medians of 0.67 to 1.9 ms. The hybrid costs about 75 µs over X25519 here (both ends' ML-KEM work and about 2.3 KB more on the wire), and the HelloRetryRequest about 35 µs over the two-share ClientHello on loopback; across a network it adds one round trip.

The secp384r1 row comes from a later run on the same Apple M1 Max (2026-12-10), in which the first three rows measured 569, 475 and 546 µs. P-384's field is larger and its inversion uses Fermat's method, so its key generation and shared secret cost about 0.5 ms more than X25519's on the two ends together.

### ML-KEM-1024 on its own (opt-in)

`MLKEM1024` (codepoint `0x0202`, draft-ietf-tls-mlkem) is ML-KEM-1024 with no classical part: the client's share is its 1,568-byte encapsulation key, the server's share the 1,568-byte ciphertext, and the key schedule's input the 32-byte shared secret. It is the one group the NSA's CNSA 2.0 profile for TLS allows (draft-becker-cnsa2-tls-profile). Beryl supports it and leaves it out of the defaults, so a connection uses it only when the application lists it:

```crystal
context = Beryl::TLS::Context::Client.new
context.list_of_groups = [Beryl::TLS::NamedGroup::MLKEM1024]
context.list_of_key_share_groups = [Beryl::TLS::NamedGroup::MLKEM1024]
context.list_of_cipher_suites = [Beryl::TLS::CipherSuite::TLS_AES_256_GCM_SHA384]
```

- A share of the wrong length, or an encapsulation key that fails the FIPS 203 §7.2 modulus check, ends the handshake with `illegal_parameter`. An altered ciphertext of the right length decapsulates to a secret the server does not hold (implicit rejection), so the client cannot open the server's first encrypted record (EncryptedExtensions) and the handshake ends with `bad_record_mac`.
- A server that lists `MLKEM1024` first asks for it with a HelloRetryRequest when the client lists it without a share, as for the hybrid.
- This gives the key exchange and the suite of that profile. The profile also requires ML-DSA-87 for CertificateVerify and for every certificate presented in the chain: see the next section. One call aligns a context's TLS negotiation rules with the CNSA 2.0 algorithm choices and refuses other negotiated algorithms: see [The CNSA 2.0 profile](#the-cnsa-20-profile).

## ML-DSA signatures (opt-in)

Beryl signs and verifies CertificateVerify with ML-DSA (FIPS 204): the schemes `mldsa44` (0x0904), `mldsa65` (0x0905) and `mldsa87` (0x0906) of draft-ietf-tls-mldsa. The signature is pure ML-DSA over the CertificateVerify content, with an empty context string, under a certificate key of the same parameter set (RFC 9881).

- **A server** needs no setting: with a certificate whose key is ML-DSA, it signs with that key's scheme for any client that offers it, and refuses a client that does not with `handshake_failure`.
- **A client** lists the schemes it accepts. They are left out of the default list, so a default client does not offer ML-DSA:

  ```crystal
  context = Beryl::TLS::Context::Client.new
  context.list_of_signature_schemes = [Beryl::TLS::SignatureScheme::MlDsa87] + context.list_of_signature_schemes
  ```

  The same list goes out as `signature_algorithms_cert`, which a server such as OpenSSL holds the whole chain to: list the scheme of every signature in the chain, not only the leaf's.
- **Client certificates** work the same way in the other direction: a server lists the schemes it asks clients for in `Context::Server#list_of_signature_schemes`.
- A scheme for another parameter set than the certificate's key is refused: with `illegal_parameter` by a server, and by a client with `decrypt_error` (the key does not verify that scheme) or, when the client did not list the scheme, `illegal_parameter`.
- `list_of_signature_schemes=` raises `ArgumentError` for an empty list and for a scheme TLS 1.3 does not sign CertificateVerify with (RSA PKCS #1 v1.5, SHA-1), on a client and on a server.

With `MLKEM1024` and `TLS_AES_256_GCM_SHA384` listed as above and a chain in which the leaf's key is ML-DSA-87 and every certificate is signed with ML-DSA-87, the key exchange, the record protection and every signature of the handshake are post-quantum. The lists alone do not hold the chain to that: a peer whose ML-DSA-87 leaf was issued by a P-256 or RSA authority is accepted when that authority is trusted, and the chain's signatures are then classical. [The CNSA 2.0 profile](#the-cnsa-20-profile) closes that gap for presented certificates: under it a presented certificate with any signature algorithm other than ML-DSA-87 (or a leaf key other than ML-DSA-87) ends the handshake with `unsupported_certificate`, while cryptographic verification and path building to a trust anchor stay with the configured `CertificateVerifier` and `TrustStore`. `Socket#meets_cnsa_2_profile?` answers what one connection negotiated. The interop matrix runs that handshake against OpenSSL 4.1.0 in both roles, each parameter set in both roles, and ML-DSA-87 client certificates in both roles.

One size to know: an ML-DSA-87 certificate is about 7.4 KB and its signature 4.6 KB, so a chain of two with CertificateVerify is about 20 KB, and a session ticket for a client that presented such a chain carries that chain (tickets are skipped past 32 KiB of client certificates).

## The CNSA 2.0 profile

`Context#require_cnsa_2_profile` holds every connection made with a context to negotiation rules aligned with the Commercial National Security Algorithm Suite 2.0 (CNSA 2.0) algorithm choices for TLS 1.3 (`draft-becker-cnsa2-tls-profile-07`), with no fallback: a peer that cannot meet them gets no connection.

```crystal
context = Beryl::TLS::Context::Server.new
context.certificate_chain = "server-mldsa87-chain.pem"
context.private_key = "server-mldsa87.key"
context.require_cnsa_2_profile
```

> [!IMPORTANT]
> This profile aligns TLS negotiation with CNSA 2.0 algorithm choices. Certification and formal validation (such as FIPS 140, NIAP, or national security system accreditation) are outside Beryl's scope: Beryl is not a validated cryptographic module. Certificate status (§11) and the CNSA certificate profile stay with whoever issues and validates the certificates.

| Rule of the profile | What Beryl checks under it | Section |
|---|---|---|
| TLS 1.3 alone | as always | §6 |
| `TLS_AES_256_GCM_SHA384`, first and alone | the one suite offered and accepted | §7.1 |
| ML-KEM-1024, first and alone, in supported_groups and key_share | the one group and the one share; a server asks for it with HelloRetryRequest when a client lists it without a share | §7.2 |
| FIPS 203 checks, `illegal_parameter` on failure | as always for `MLKEM1024` | §5 |
| `mldsa87` first and alone in signature_algorithms, signature_algorithms_cert and CertificateRequest | the one scheme in each; no GREASE value ahead of it (GREASE is turned off) | §8.1 to §8.3 |
| Certificates signed with ML-DSA-87, CertificateVerify with ML-DSA-87 | every certificate presented on the wire must carry an ML-DSA-87 signature algorithm and the leaf must hold an ML-DSA-87 key, else `unsupported_certificate`; the context's own configured chains are held to the same | §8.4, §8.5 |
| The client authenticates the server by a chain to a trusted authority (and the server authenticates the client the same way when requesting client certificates) | a client that skips verification starts no handshake, and neither does a client context — or a server context that requests client certificates (`ClientVerifyMode::Required`; servers default to `ClientVerifyMode::None`) — whose certificate verifier does not declare that it validates chains to a trust anchor (`CertificateVerifier#validates_chain_to_trust_anchor?`; `InsecureVerifier` does not, and subclasses of `WebPkiVerifier` or `ClientCertificateVerifier` do not inherit `true` and must declare it themselves) | §8, §8.3, §8.4 |
| The client answers a CertificateRequest with a certificate; an empty client Certificate ends the handshake | a client with no certificate ends the handshake itself (`handshake_failure`, and an error that names the profile); on a server `ClientVerifyMode::Optional` starts no handshake and `Required` answers an empty Certificate with `certificate_required` | §8.4 |
| `psk_dhe_ke` alone; resumption allowed | as always, with a fresh ML-KEM-1024 exchange. Each ticket records, sealed under the ticket key, whether the handshake it came from met the profile by what it negotiated; a server resumes only a ticket that says so, whichever context sealed it and whenever the ticket key was set, and a client offers only a cached session that did. Tickets and cached sessions from before the call are dropped | §9, §10 |
| No early_data | as always | §12 |

**What the profile checks vs. what stays with the verifier.** The profile itself checks the context settings, the negotiated suite and group, every `CertificateVerify` scheme, the leaf public key type and `signature_algorithm` on every certificate presented on the wire (and on every chain configured on the context), and the ticket/session-cache profile flag. It leaves to the configured `CertificateVerifier` and `TrustStore` all path-validation work: cryptographic verification of the signatures linking the chain, path building to a trust anchor, the trust anchor's own key and signature algorithm (since trust anchors live in the `TrustStore` and need not appear on the wire), validity windows, X.509 extensions, hostname/IP matching, and revocation checking.

The profile is a property of the whole context, checked twice:

- **At the call.** `require_cnsa_2_profile` sets the lists, then reads every setting the context already holds and raises `Beryl::TLS::Error` ("the CNSA 2.0 profile cannot be applied to this context: ...") when one breaks the profile. The switch stays on, so that context makes no connection.
- **At the start of every connection.** The same check runs over the context as it then stands, so the order of the configuration calls does not matter: a list changed after the call, a chain that is not an ML-DSA-87 chain, a replaced verifier or any other setting above ends the handshake before any handshake message is sent, and the error says which. `Context#cnsa_2_profile_violation` returns the same words, or nil.

Every setting of a context has a written decision (set by the profile, checked, or free to change, with the reason) in `Cnsa2Profile::CLIENT_SETTING_DECISIONS` and `SERVER_SETTING_DECISIONS`. A spec compares those tables with the contexts' instance variables, so a setting added to a context later fails the suite until it is given a decision.

A server that receives the profile's values among others selects the profile's values, as the draft asks ("MUST select ... if offered"); a peer that cannot use them gets no connection.

**Asking a connection.** `Socket#meets_cnsa_2_profile?` answers from what one handshake negotiated, whether or not its context required the profile: the suite, the group, the scheme of every CertificateVerify and the leaf key and signature algorithm on every certificate presented on the wire, or, for a resumed session, the ticket's record and the fresh exchange. `Socket#cnsa_2_profile_violation` says which rule a connection missed. Under the profile a handshake that would answer false ends with `handshake_failure` instead of connecting. Like the switch, the answer reflects negotiation alignment with CNSA 2.0 algorithm choices; certification and validation remain outside Beryl's scope.

Not covered: external pre-shared keys (§9; Beryl has none), DTLS (§13; Beryl has none), and fetching revocation lists or OCSP answers (§11).

## Client certificates on the client

A client presents a certificate when the server sends a CertificateRequest and its context holds one:

```crystal
context = Beryl::TLS::Context::Client.new
context.certificate_chain = "client-chain.pem" # leaf first
context.private_key = "client.key"             # PKCS #8, SEC 1 or PKCS #1
```

- The client signs CertificateVerify with the first scheme its key supports (P-256 `ecdsa_secp256r1_sha256`, RSA `rsa_pss_rsae_sha256/384/512`, `ed25519`) that the request's `signature_algorithms` lists, using the client context string (RFC 9846 §4.4.3). Certificate and CertificateVerify enter the transcript after the server's Finished and before the client's.
- With no certificate configured, or no scheme in common, the client sends an empty Certificate and the server decides (§4.4.2.4). A client held to [the CNSA 2.0 profile](#the-cnsa-20-profile) ends the handshake instead.
- `certificate_authorities` is checked for its form (an empty list is a `decode_error`) and otherwise informational: a configured certificate is sent whatever authorities the server names.
- A chain without its key, or a key without its chain, raises `Beryl::TLS::Error` naming the missing half when a handshake needs the certificate.

## Client certificates on the server

A server asks for client certificates (mutual TLS) when its context says so:

```crystal
context = Beryl::TLS::Context::Server.new
context.certificate_chain = "chain.pem"
context.private_key = "server.key"
context.client_verify_mode = Beryl::TLS::ClientVerifyMode::Required # or Optional
context.client_ca_certificates = "clients-ca.pem"                     # or client_trust_store=

# After the handshake:
socket.peer_certificate.try(&.subject.to_s) # => "CN=alice", for messages; compare names with ==
socket.list_of_peer_certificates            # the client's chain, leaf first
```

- `Optional` sends a CertificateRequest, verifies a chain the client sends, and accepts an empty Certificate (no peer certificate). `Required` refuses an empty Certificate with the `certificate_required` alert (RFC 9846 §4.4.2.4). `verify_mode = VerifyMode::Peer` maps to `Required`, as `OpenSSL::SSL::Context::Server` takes it.
- The CertificateRequest has an empty context, lists the CertificateVerify schemes above in `signature_algorithms` (with the `rsa_pkcs1` schemes added in `signature_algorithms_cert`), and names the client trust store's roots in `certificate_authorities` while their names fit in `largest_certificate_authorities_bytesize` (16 KiB).
- The chain goes through `ClientCertificateVerifier`: B4's `ChainVerification` to the client trust store, purpose `clientAuth`, the digitalSignature key usage when present, no name check. Failures map to alerts as on the client: expired `certificate_expired`, no trusted path `unknown_ca`, revoked `certificate_revoked`, anything else `bad_certificate`. A CertificateVerify that does not verify ends the handshake with `decrypt_error`. `client_certificate_verifier=` replaces the verifier. There is no default trust store: a server that asks for client certificates names the authorities that issue them.
- Resumption keeps the identity: a ticket records the client's chain (up to 32 KiB; after a larger chain no tickets are sent), and a resumed connection has the same `peer_certificate`. A server that asks for certificates verifies that chain again when it resumes (a trust store change or an expired leaf gives a full handshake), and one that requires a certificate gives a full handshake to a ticket from a session without one. Tickets sealed in an earlier format (format 1 or 2, before Beryl 0.2.9) are not resumed.

## Choosing ALPN per handshake

A server can choose the ALPN protocols it selects from for each handshake, for example to stop taking HTTP/2 connections while it holds as many as it serves:

```crystal
context.alpn_protocols = ["h2", "http/1.1"]
context.alpn_protocol_chooser = -> do
  http2_connections.count < 64 ? ["h2", "http/1.1"] : ["http/1.1"]
end
```

- The chooser is called once per handshake whose client offers ALPN, also when a HelloRetryRequest makes the client send a second ClientHello, and its list replaces `list_of_alpn_protocols` for that handshake, in order of preference.
- A list with nothing in common with the client's ends with `no_application_protocol`; an empty list negotiates no protocol, as an empty `list_of_alpn_protocols` does.
- Handshakes run concurrently, so the chooser must be safe to call from several fibers. A chooser that raises ends that handshake with `internal_error` (a `Beryl::TLS::Error`, so an accepting `Beryl::TLS::Server` reports it as a failed connection).
- Nil (the default) selects from `list_of_alpn_protocols`, as before.

## A certificate per server name

One server can present a different certificate for each name a client asks for in its server_name (SNI, RFC 6066 §3):

```crystal
site = Beryl::TLS::CertifiedKey.from_pem(File.read("site-chain.pem"), File.read("site-private-key.pem"))
docs = Beryl::TLS::CertifiedKey.from_pem(File.read("docs-chain.pem"), File.read("docs-private-key.pem"))
context = Beryl::TLS::Context::Server.new
context.list_of_certified_keys_by_server_name = {
  "example.com" => site, "www.example.com" => site, "docs.example.org" => docs,
}
context.refuses_unrecognized_server_names = true # the default
```

- The client's name is lowercased and a trailing dot removed, then matched exactly against the hash's keys, which are written the same way: the setter raises `ArgumentError` for a key in uppercase, with a trailing dot, with a wildcard, or empty, and keeps its own copy of the hash. There is no wildcard expansion: a wildcard certificate is listed under each name it serves.
- The chosen key gives both the Certificate message and the CertificateVerify signature and its scheme, so names can carry keys of different types.
- With `refuses_unrecognized_server_names?` (the default), a ClientHello that names no server, or a server the hash does not list, ends with the `unrecognized_name` alert (112) before any ServerHello. Set it to false to present the single certificate (`certified_key=`, or `certificate_chain=` with `private_key=`) to such clients instead.
- The certificate is chosen from the first ClientHello. A second ClientHello (after a HelloRetryRequest) that names another server, or names one where the first named none, ends with `illegal_parameter`.
- An empty hash (the default) presents the single certificate to every client, as before.
- `certified_key_for_server_name(name)` answers which key a name gets, for checks at boot.
- A session ticket records the server name it was issued under and resumes only under that same name, so a ticket never carries a connection from one certificate to another.

## Limits

Set through `Context#limits = Beryl::TLS::Limits.new(...)`; the defaults are the plan's (§4).

| Limit | Default |
|---|---|
| Ciphertext record | 16,640 bytes (`record_overflow` above) |
| Inner plaintext | 16,385 bytes |
| Handshake message | 64 KiB, refused from its header |
| Server certificate chain | 64 KiB and 10 certificates |
| Client certificate chain (server side) | 64 KiB and 10 certificates, the same limits |
| HelloRetryRequest | one |
| Handshake deadline | 10 seconds, when the IO is a socket |
| KeyUpdate | 32 per minute |
| Warning alerts in a row | 1 (closes CVE-2016-8610's class) |
| Empty records in a row | 32 |
| Refused 0-RTT bytes skipped | 16,384 |
| Client ticket cache | 256 server names, 4 tickets each; a ticket is offered only by a context with the same certificate verifier as the connection that received it |
| Records under one sending key | 16,777,216, then an automatic KeyUpdate (`largest_record_count_per_key`; RFC 9846 §5.5) |
| record_size_limit announced | 16,385 (`record_size_limit`, 64 to 16,385); once both ends sent one, a larger record is refused before it is opened (`record_overflow`) |
| Tickets per handshake | 0 to 16 (`Context::Server#session_ticket_count=`) |

## Secrets

Each handshake wipes the secrets it derives when it ends, finished or not:
the (EC)DHE shared secret, the key schedule's stage secrets and the
handshake traffic secrets always, and the application traffic, exporter and
resumption master secrets too when the handshake failed. A connection wipes
its traffic secrets, its exporter and resumption master secrets and its
record IVs when it closes and after any failure; `export_keying_material`
then raises `ConnectionClosed`. Each KeyUpdate wipes the secret and the
record protection it replaces.

An alert that arrives in plaintext while keys are installed (a server
waiting for the client's flight accepts one, since a client that refused
the ServerHello has no keys) is raised as `UnauthenticatedAlert`, a
`PeerAlert` whose message says it may not come from the peer. A
change_cipher_spec record is accepted only after the first ClientHello and
only between handshake messages; a ticket whose issue time lies in the
future is never resumed.

## Seam for the standard library and Amber

The classes are shaped like `OpenSSL::SSL`, so the crystal-alpha fork can alias them under a flag and Amber can use them directly: `Context::Client` (`.insecure`, `ca_certificates=`, `alpn_protocol=`, `verify_mode=`, and `certificate_chain=` with `private_key=` for a client certificate sent when the server asks for one), `Context::Server` (`certificate_chain=`, `private_key=`, `alpn_protocol=`, `verify_mode=`, `client_ca_certificates=`), `Socket::Client.new(io, context, sync_close, hostname)`, `Socket::Server.new(io, context, sync_close, accept)`, `Server` (a `::Socket::Server`, `start_immediately`, and `tcp_nodelay?`, on by default, which sets `TCP_NODELAY` on each accepted `TCPSocket`), and on a socket `alpn_protocol`, `cipher`, `tls_version`, `hostname`, `peer_certificate`. Errors descend from `Beryl::TLS::Error` and carry the alert. `Socket::Server` made with `accept: false` runs its handshake on first use, so an accept loop never waits on a slow client. Sockets that `Server` accepts raise TLS failures from reads and writes as `ConnectionFailed`, an `IO::Error` carrying the TLS error, so `HTTP::Server#bind(Beryl::TLS::Server.new(tcp_server, context))` ends a failed handshake quietly as it does any broken connection (`Socket#is_raising_io_errors=` sets this on any socket).

### Reusing a connection

Before a connection pool hands a TLS connection to the next request, it asks `socket.holds_unread_bytes?`. The answer is true when any byte the peer sent waits in the socket unread: decrypted application data that no read has taken, or bytes the record layer already received from the IO and has not opened (a whole record, or the start of one). A connection pool reuses a connection only when this is false *and* the kernel receive queue of the underlying socket is empty (for example `recv` with `MSG_PEEK | MSG_DONTWAIT` returning `EAGAIN`); together the two checks mean no byte of a previous response can reach the next request. `socket.count_of_unread_plaintext_bytes` gives the decrypted part alone, as a count. Neither reads from the IO or blocks, and neither ever sees bytes still in the kernel.

## Evidence

- RFC 8448: every secret, key, IV and Finished value of §3 to §5 (`spec/beryl/tls/key_schedule_spec.cr`); every protected record of §3 and §5 (`record_layer_spec.cr`); the client engine reproduces §3's Finished, application data and close_notify records byte for byte from the trace's server flight, the server engine reproduces §3's ServerHello and handshake secrets, and every handshake message of §3 to §7 decodes and re-encodes byte for byte (`rfc8448_handshake_spec.cr`). The trace server key is RSA-1024, which Beryl refuses by design; the specs check its signatures with a spec-only verifier.
- Loopback handshakes for every suite, group and key type, HelloRetryRequest, resumption, ALPN, KeyUpdate, close_notify and each refusal (`handshake_spec.cr`); the certificate per server name, its `unrecognized_name` refusals and tickets bound to one name (`server_name_certificate_spec.cr`); the ALPN chooser (`alpn_protocol_chooser_spec.cr`); `X25519MLKEM768` defaults, its wire layout, each malformed share on both sides, and the HelloRetryRequest paths to and from it (`hybrid_key_exchange_spec.cr`); `secp384r1` through HelloRetryRequest from a server that takes it alone, its share sizes and refused points on both sides, every Wycheproof `ecdh_secp384r1_ecpoint_test.json` case through the exchange, and the warning for a connection without a post-quantum group (`secp384r1_key_exchange_spec.cr`).
- Interop: 62 cells against OpenSSL 4.1.0 (`s_client`, `s_server`), curl 8.23.0 and Go 1.27.4's crypto/tls, in both roles, each tool pinned and checked by sha256 (`scripts/interop/`, `TOOLS.md` there; CI job `tls-interop`), `X25519MLKEM768` with each of them included. `--chrome PATH` adds headless Google Chrome loading a page from the example server, and `--cloudflare` adds the example client fetching Cloudflare's `/cdn-cgi/trace`; both negotiate `X25519MLKEM768` (65 cells in all).
- Fuzzing: `spec/fuzz/tls_handshake_fuzz.cr` mutates recorded handshakes through every decoder and both state machines; 200,000 iterations in CI (`tls-fuzz`).
- BoGo, BoringSSL's TLS test suite at a pinned commit, through `spec/bogo/beryl_bogo_shim.cr` (CI job `tls-bogo`). Every enabled test passes. `spec/bogo/config.json` gives a reason for each disabled test: the test needs TLS 1.2 (B6), a group or feature Beryl does not have, or a behavior where Beryl follows RFC 9846 and BoringSSL is stricter or picks another alert. The shim declines a test (exit 89) that asks for something Beryl does not do and logs the flag that declined it.
- tlsfuzzer's TLS 1.3 scripts at pinned commits against the example server (CI job `tls-tlsfuzzer`), every probe of each script (`-n 0` where a script samples). `scripts/tlsfuzzer/config.json` lists each script's expected failures and each script not run, with a reason for every one.

## Running the gates

```sh
/usr/bin/ruby scripts/interop/install_tools.rb /tmp/interop-tools
/usr/bin/ruby scripts/interop/run_matrix.rb /tmp/interop-tools --report interop-report.md
crystal-alpha build --release spec/fuzz/tls_handshake_fuzz.cr -o tls_handshake_fuzz && ./tls_handshake_fuzz 1000000 SEED
/usr/bin/ruby scripts/bogo/run_bogo.rb /tmp/bogo --report bogo-report.md
/usr/bin/ruby scripts/tlsfuzzer/run_tlsfuzzer.rb /tmp/tlsfuzzer --report tlsfuzzer-report.md
```

Each script fetches its peers at pinned versions and checks them (sha256 for downloads, the commit hash for git checkouts) before it builds anything, and exits 1 on any failure the configs do not explain.
