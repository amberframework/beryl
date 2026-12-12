# RFC map

This map ties each protocol or format feature Beryl implements to the RFC (or NIST, FIPS or ITU-T) sections it follows, the source that implements it, the specs that exercise it, and the limits it enforces. Built from commit `4facea8894f4af4e90f7ded1861df998effdc917` (main, Beryl 0.2.10).

**How to read it.** Each row names one feature. *Limits* lists every size, count, length or allowed-character rule the code enforces or the standard sets, with its value and where the value lives (constant or setting). *Boundary-tested* is `yes` only when a spec asserts the smallest valid and the largest valid value and one step outside each, with the exact error; when one side cannot occur (a count below 0, a fixed size whose smallest and largest are the same, a two-byte length past 65,535, a top that is the integer type's own maximum, such as `Int32::MAX` PBKDF2 iterations, which no spec can run in reasonable time and one past which cannot be written) the row says so and is judged on the edges that can. `partial` names the edges that are asserted; `no` means none are. *Gap issue* links the issue that asks for each missing boundary spec. x509-limbo and Wycheproof cases count only for the edges their files hold, and x509-limbo asserts a verdict, not a reason.

**How to update it.** Edit the row in the same pull request that changes the feature, its limits or its specs: the line range, the spec description, the Boundary-tested verdict, and the gap issue (close the issue when its spec lands and change the verdict to `yes`). A new feature that follows a standard gets its row in the pull request that adds it.

Beryl speaks TLS 1.3 only. The TLS code cites RFC 9846, the revision of RFC 8446; the section numbers used below are the same in both.

## Contents

- TLS: RFC 8446, RFC 6066, RFC 7301, RFC 8449, RFC 8701
- Hashes, MACs and key derivation: FIPS 180-4, FIPS 202, RFC 2104, RFC 5869, RFC 8018
- Ciphers: SP 800-38D, RFC 8439, XChaCha20-Poly1305, SP 800-38A
- Public key: RFC 7748, RFC 8032, FIPS 186-5 / SEC 1, RFC 8017, FIPS 203, FIPS 204, legacy MD5 and SHA-1
- Encodings and certificates: X.690 DER, RFC 7468, RFC 5280, RFC 9525, private key files
- RFC requirements the code does not implement

## RFC 8446: The Transport Layer Security (TLS) Protocol Version 1.3

Beryl's TLS 1.3 client and server. The code cites RFC 9846, the revision of RFC 8446; the section numbers below are the same in both. Beryl speaks TLS 1.3 only: no TLS 1.2 or older is ever negotiated.

| Feature | RFC section | Source | Specs | Limits | Boundary-tested | Gap issue |
|---|---|---|---|---|---|---|
| Refuse a record whose content type is not change_cipher_spec, alert, handshake or application_data, from its header | RFC 8446 5.1 Record Layer | `src/beryl/tls/record_layer.cr:286-292` | `spec/beryl/tls/record_layer_spec.cr` "refuses a record of an unknown type from its header, before reading its body (unexpected_message)"; `spec/beryl/tls/record_layer_spec.cr` "RFC 8446 record layer boundaries" / "content type 20 to 23 (§5.1)" | content type 20 to 23 (`ContentType::ChangeCipherSpec` to `ContentType::ApplicationData`); anything else is `unexpected_message` | yes | [#86](https://github.com/amberframework/beryl/issues/86) (TLS-1) |
| Refuse a plaintext record over 2^14 bytes | RFC 8446 5.1 Record Layer | `src/beryl/tls/record_layer.cr:337-340` | `spec/beryl/tls/record_layer_spec.cr` "refuses a plaintext record over 2^14 bytes"; `spec/beryl/tls/record_layer_spec.cr` "RFC 8446 record layer boundaries" / "plaintext fragment of 1 to 2^14 bytes (§5.1)" | TLSPlaintext.length <= 2^14 = 16,384 (`RecordLayer::LARGEST_FRAGMENT_BYTESIZE`); over is `record_overflow` | yes | [#87](https://github.com/amberframework/beryl/issues/87) (TLS-2) |
| Refuse a zero-length handshake fragment | RFC 8446 5.1 Record Layer | `src/beryl/tls/record_layer.cr:350-352` | `spec/beryl/tls/record_layer_spec.cr` "refuses plaintext application data and a zero-length handshake fragment"; "reassembles a large handshake message sent one byte per record in linear time" | handshake fragment length >= 1; 0 is `unexpected_message` | yes: 0 refused, 1 accepted (largest side is the 2^14 row above) | |
| Refuse a TLSCiphertext over 2^14 + 256 bytes before reading its body | RFC 8446 5.2 Record Payload Protection | `src/beryl/tls/record_layer.cr:293-296` | `spec/beryl/tls/record_layer_spec.cr` "refuses a ciphertext record over 16,640 bytes before reading it"; `spec/beryl/tls/record_layer_spec.cr` "RFC 8446 record layer boundaries" / "TLSCiphertext length 17 to 2^14 + 256 (§5.2)" | TLSCiphertext.length <= 2^14 + 256 = 16,640 (`RecordProtection::LARGEST_CIPHERTEXT_BYTESIZE`); over is `record_overflow`; under 17 bytes (tag plus content type) fails to open (`bad_record_mac`) | yes | [#88](https://github.com/amberframework/beryl/issues/88) (TLS-3) |
| Refuse a protected record whose content is over 2^14 bytes | RFC 8446 5.2 Record Payload Protection | `src/beryl/tls/record_layer.cr:322-325`; `src/beryl/tls/record_protection.cr:105-108` (the inner-plaintext limit refuses such a record first; the content check at `src/beryl/tls/record_layer.cr:333-335` is a second line no input reaches) | `spec/beryl/tls/record_layer_spec.cr` "refuses a protected record whose plaintext is over 2^14 bytes"; "splits data into records of at most 2^14 bytes, or the peer's record size limit"; "accepts 32 empty records in a row and refuses the 33rd" | content <= 16,384 (`RecordLayer::LARGEST_FRAGMENT_BYTESIZE`); over is `record_overflow` | yes: 16,385 bytes of content refused with `record_overflow` (by the inner-plaintext limit), 16,384 and 0 read back (below 0 cannot occur) | |
| Refuse a TLSInnerPlaintext (content, type and padding) over 2^14 + 1 bytes, and one that is all padding | RFC 8446 5.4 Record Padding | `src/beryl/tls/record_protection.cr:105-118`; `src/beryl/tls/record_layer.cr:322-325` | `spec/beryl/tls/record_layer_spec.cr` "refuses a protected record whose inner plaintext, padding included, is over 2^14 + 1 bytes"; "refuses an inner plaintext that is all padding"; "splits data into records of at most 2^14 bytes, or the peer's record size limit" | inner plaintext <= 16,385 (`RecordProtection::LARGEST_INNER_PLAINTEXT_BYTESIZE`), over is `record_overflow`; no nonzero content type is `unexpected_message` | yes: 16,386 refused, 16,385 accepted; all padding refused, 1 byte (type alone) accepted | |
| Refuse to seal an inner plaintext over 2^14 + 1 bytes | RFC 8446 5.2 Record Payload Protection | `src/beryl/tls/record_protection.cr:59-64` | `spec/beryl/tls/record_layer_spec.cr` "RFC 8446 record layer boundaries" / "sealing an inner plaintext of 1 to 2^14 + 1 bytes (§5.2, §5.4)" | content + 1 + padding <= 16,385 (`RecordProtection::LARGEST_INNER_PLAINTEXT_BYTESIZE`); over raises `Beryl::TLS::Error` (`internal_error`) | yes | [#89](https://github.com/amberframework/beryl/issues/89) (TLS-4) |
| Stop before the 64-bit sequence number wraps | RFC 8446 5.3 Per-Record Nonce | `src/beryl/tls/record_protection.cr:159-164` | `spec/beryl/tls/record_layer_spec.cr` "RFC 8446 record layer boundaries" / "sequence number 0 to 2^64 - 2 (§5.3)" | sequence number <= 2^64 - 1 (`UInt64::MAX`); the record after it raises `internal_error` | yes | [#90](https://github.com/amberframework/beryl/issues/90) (TLS-5) |
| Move to a new sending key (KeyUpdate) before the per-key record limit | RFC 8446 5.5 Limits on Key Usage | `src/beryl/tls/socket.cr` (`write_application_data_holding_lock`, `record_count_left_under_key`); `src/beryl/tls/limits.cr:31-35,48,53` | `spec/beryl/tls/handshake_spec.cr` "moves to a new sending key on its own before the per-key record limit"; `spec/beryl/tls/handshake_spec.cr` "seals at most 4 records under one key with a limit of 4, and moves to the next key for the 5th"; "seals one record per key with a limit of 1"; "splits one long write across keys so no key seals more than its limit"; "refuses a per-key limit of 0" | `Limits#largest_record_count_per_key` default 16,777,216 (2^24, under the AES-GCM limit of 2^24.5 records); the KeyUpdate that retires a key is the one record sealed past the limit; 0 raises `ArgumentError` | yes | [#91](https://github.com/amberframework/beryl/issues/91) (TLS-6) |
| Allow one compatibility change_cipher_spec, the single byte 0x01, outside a handshake message | RFC 8446 5 Record Protocol; D.4 Middlebox Compatibility Mode | `src/beryl/tls/record_layer.cr:301-312` | `spec/beryl/tls/record_layer_spec.cr` "refuses a second change_cipher_spec, or one that is not the single byte 1"; "refuses a change_cipher_spec between the fragments of a handshake message (unexpected_message)"; "reassembles a message split over records and skips one compatibility change_cipher_spec before it"; `spec/beryl/tls/record_layer_spec.cr` "RFC 8446 record layer boundaries" / "compatibility change_cipher_spec of exactly the byte 0x01 (§5, Appendix D.4)" | length exactly 1, value 0x01, at most one; else `unexpected_message` | yes | [#92](https://github.com/amberframework/beryl/issues/92) (TLS-7) |
| Read an alert as exactly two bytes | RFC 8446 6 Alert Protocol | `src/beryl/tls/record_layer.cr:384-386` | `spec/beryl/tls/record_layer_spec.cr` "refuses an empty alert record (unexpected_message)"; "refuses an alert inside a handshake message, and an alert that is not two bytes"; "raises PeerAlert with the peer's description"; `spec/beryl/tls/record_layer_spec.cr` "RFC 8446 record layer boundaries" / "alert record of exactly 2 bytes (§6)" | alert length 2; 0 is `unexpected_message`, any other length `decode_error` | yes | [#93](https://github.com/amberframework/beryl/issues/93) (TLS-8) |
| Let one user_canceled warning through and refuse the next in a row | RFC 8446 6.1 Closure Alerts | `src/beryl/tls/record_layer.cr:398-406` | `spec/beryl/tls/record_layer_spec.cr` "lets one user_canceled warning through and refuses the second in a row" | `Limits#largest_consecutive_warning_alert_count` = 1; the next is `unexpected_message` | yes: 1 accepted, 2 refused (below 0 cannot occur) | |
| Bound empty application_data records in a row | RFC 8446 5.4 Record Padding (zero-length application data) | `src/beryl/tls/record_layer.cr:355-364` | `spec/beryl/tls/record_layer_spec.cr` "accepts 32 empty records in a row and refuses the 33rd" | `Limits#largest_consecutive_empty_record_count` = 32; the 33rd is `unexpected_message` | yes: 32 accepted, 33 refused (below 0 cannot occur) | |
| Refuse a handshake message over the size limit as soon as its header arrives | RFC 8446 4 Handshake Protocol (uint24 length) | `src/beryl/tls/record_layer.cr:466-471,487-489` | `spec/beryl/tls/record_layer_spec.cr` "refuses a handshake message longer than the limit as soon as its header arrives"; "reassembles a large handshake message sent one byte per record in linear time"; `spec/beryl/tls/rfc8446_hello_and_key_share_limits_spec.cr` "accepts declared lengths 0 and 65,536, and refuses 65,537 on first or second message (illegal_parameter)" | `Limits#largest_handshake_message_bytesize` = 65,536 (body, header excluded; RFC allows up to 2^24 - 1); over is `illegal_parameter` | yes: 0, 65,536 accepted; 65,537 refused on header alone for first and second messages in buffer | [#94](https://github.com/amberframework/beryl/issues/94) (TLS-9) |
| Refuse an extension type that appears twice in one block | RFC 8446 4.2 Extensions | `src/beryl/tls/messages/handshake_messages.cr:38-52` | `spec/beryl/tls/rfc8446_hello_and_key_share_limits_spec.cr` "reads empty, distinct, and 65,531-byte extensions, and refuses truncated or duplicate entries" | each extension type at most once; a repeat is `illegal_parameter`; extension_data<0..2^16-1> | yes: empty, 16 distinct, 65,531-byte max in block, truncated (`decode_error`), duplicate known & unknown types (`illegal_parameter`) asserted | [#95](https://github.com/amberframework/beryl/issues/95) (TLS-10) |
| Read ClientHello and ServerHello legacy_session_id of at most 32 bytes | RFC 8446 4.1.2 Client Hello; 4.1.3 Server Hello | `src/beryl/tls/messages/handshake_messages.cr:95-96,153-154` | `spec/beryl/tls/rfc8446_hello_and_key_share_limits_spec.cr` "accepts 0 and 32 bytes and refuses 33 bytes (decode_error) in both ClientHello and ServerHello" | legacy_session_id<0..32>; 33 is `decode_error` | yes: 0, 32 accepted; 33 refused with `decode_error` in ClientHello and ServerHello | [#96](https://github.com/amberframework/beryl/issues/96) (TLS-11) |
| Read the ClientHello cipher_suites list | RFC 8446 4.1.2 Client Hello | `src/beryl/tls/messages/handshake_messages.cr:97-99` | `spec/beryl/tls/rfc8446_hello_and_key_share_limits_spec.cr` "accepts 2 and 65,534 bytes and refuses 0, 1, 3, and 65,535 bytes (decode_error)" | cipher_suites<2..2^16-2>, even length; 0 bytes or an odd length is `decode_error` | yes: 2, 65,534 accepted; 0, 1, 3, 65,535 refused with `decode_error` | [#97](https://github.com/amberframework/beryl/issues/97) (TLS-12) |
| Require legacy_compression_methods to be the one byte 0 | RFC 8446 4.1.2 Client Hello | `src/beryl/tls/messages/handshake_messages.cr:100`; `src/beryl/tls/server_handshake.cr:358-360` | `spec/beryl/tls/rfc8446_hello_and_key_share_limits_spec.cr` "accepts [0], refuses an empty list (decode_error), and refuses [0, 1] and [1] (illegal_parameter)" | legacy_compression_methods<1..2^8-1>, exactly [0] in TLS 1.3; empty is `decode_error`, anything else `illegal_parameter` | yes: [0] accepted; empty refused (`decode_error`); [0, 1] and [1] refused (`illegal_parameter`) | [#98](https://github.com/amberframework/beryl/issues/98) (TLS-13) |
| Refuse a ClientHello whose legacy_version is SSL 3.0 or older | RFC 8446 4.1.2 Client Hello; D.5 Security Restrictions Related to Backward Compatibility | `src/beryl/tls/server_handshake.cr:350-353` | `spec/beryl/tls/handshake_spec.cr` "refuses a ClientHello whose legacy_version is SSL 3.0 or older (protocol_version)"; `spec/beryl/tls/rfc8446_hello_and_key_share_limits_spec.cr` "accepts 0x0301, 0x0303, 0x0304, and 0xFFFF and refuses 0x0300 (protocol_version)" | legacy_version >= 0x0301 (`ProtocolVersion::TLS_1_0`); lower is `protocol_version` | yes: 0x0301, 0x0303, 0x0304, 0xFFFF accepted; 0x0300 refused (`protocol_version`) | [#99](https://github.com/amberframework/beryl/issues/99) (TLS-14) |
| Server: negotiate TLS 1.3 only, from supported_versions | RFC 8446 4.2.1 Supported Versions | `src/beryl/tls/messages/extension_codec.cr:74-80`; `src/beryl/tls/server_handshake.cr:354-357` | `spec/beryl/tls/handshake_spec.cr` "refuses a ClientHello without TLS 1.3 (protocol_version)"; `spec/beryl/tls/rfc8446_hello_and_key_share_limits_spec.cr` "decodes 2 and 254 bytes, refuses 0, 1, and 255 bytes (decode_error), and negotiates TLS 1.3 only" | versions<2..254>, even length, must list 0x0304; no 0x0304 is `protocol_version`; a bad length is `decode_error` | yes: 2 and 254 bytes accepted; 0, 1, 255 refused (`decode_error`); [0x0303] and absent refused (`protocol_version`) | [#100](https://github.com/amberframework/beryl/issues/100) (TLS-15) |
| Client: accept only a ServerHello that selects TLS 1.3 with legacy_version 0x0303 | RFC 8446 4.1.3 Server Hello; 4.2.1 Supported Versions | `src/beryl/tls/client_handshake.cr:322-328` | `spec/beryl/tls/rfc8446_hello_and_key_share_limits_spec.cr` "enforces selected_version 0x0304 and legacy_version 0x0303 (RFC 8446 §4.1.3, #101)" | selected_version == 0x0304, legacy_version == 0x0303; else `protocol_version` | yes: 0x0304/0x0303 accepted; selected 0x0303, 0x0305, absent and legacy 0x0302, 0x0304 refused (`protocol_version`) | [#101](https://github.com/amberframework/beryl/issues/101) (TLS-16) |
| Client: require the echoed session id and null compression in a ServerHello | RFC 8446 4.1.3 Server Hello | `src/beryl/tls/client_handshake.cr:329-332` | `spec/beryl/tls/rfc8446_hello_and_key_share_limits_spec.cr` "enforces legacy_session_id_echo and legacy_compression_method == 0 (RFC 8446 §4.1.3, #102)" | legacy_session_id_echo == the client's; legacy_compression_method == 0; else `illegal_parameter` | yes: matching 32-byte id and compression 0 accepted; 31-byte, altered, and compression 1 refused (`illegal_parameter`); 33-byte refused (`decode_error`) | [#102](https://github.com/amberframework/beryl/issues/102) (TLS-17) |
| Client: refuse a ServerHello random that carries a downgrade sentinel | RFC 8446 4.1.3 Server Hello | `src/beryl/tls/client_handshake.cr:352-357` | `spec/beryl/tls/rfc8446_hello_and_key_share_limits_spec.cr` "refuses DOWNGRD\\x01 and DOWNGRD\\x00 at bytes 24..31, and accepts near-sentinel randoms (RFC 8446 §4.1.3, #103)" | last 8 bytes of random != `DOWNGRD\x01` and != `DOWNGRD\x00`; either is `illegal_parameter` | yes: DOWNGRD\x02 and shifted bytes 23..30 accepted; DOWNGRD\x01 and DOWNGRD\x00 refused (`illegal_parameter`) | [#103](https://github.com/amberframework/beryl/issues/103) (TLS-18) |
| Client: refuse a ServerHello or HelloRetryRequest extension outside the allowed set, or one not offered | RFC 8446 4.1.3 Server Hello; 4.1.4 Hello Retry Request; 4.2 Extensions | `src/beryl/tls/client_handshake.cr:342-351` | `spec/beryl/tls/rfc8446_hello_and_key_share_limits_spec.cr` "enforces allowed and offered extensions in ServerHello and HelloRetryRequest (RFC 8446 §4.1.3, §4.1.4, #104)" | ServerHello: key_share, pre_shared_key, supported_versions; HelloRetryRequest: key_share, cookie, supported_versions; else `unsupported_extension` | yes: allowed pair accepted; ServerHello+cookie, HRR+pre_shared_key, and unsolicited pre_shared_key refused (`unsupported_extension`) | [#104](https://github.com/amberframework/beryl/issues/104) (TLS-19) |
| Client: answer at most one HelloRetryRequest, for a group it offered without a share, that changes the ClientHello | RFC 8446 4.1.4 Hello Retry Request | `src/beryl/tls/client_handshake.cr:78-85,361-380` | `spec/beryl/tls/hybrid_key_exchange_spec.cr` "is refused when it names X25519MLKEM768"; "is refused when it names X25519, the second default share"; `spec/beryl/tls/cnsa_2_profile_spec.cr` "refuses a HelloRetryRequest that names another group (§7.2, illegal_parameter)"; `spec/beryl/tls/rfc8446_hello_and_key_share_limits_spec.cr` "answers one cookie-only HelloRetryRequest, refuses one that changes nothing (illegal_parameter), and refuses a second (unexpected_message)" | HelloRetryRequest count <= 1 (a second is `unexpected_message`); group not offered or already shared is `illegal_parameter`; no group and no cookie is `illegal_parameter` | yes: 1 cookie-only HRR accepted; empty HRR refused (`illegal_parameter`); 2nd HRR refused (`unexpected_message`) | [#105](https://github.com/amberframework/beryl/issues/105) (TLS-20) |
| Server: hold the second ClientHello to the changes a HelloRetryRequest allows | RFC 8446 4.1.2 Client Hello; 4.1.4 Hello Retry Request | `src/beryl/tls/server_handshake.cr:388-408,448-452` | `spec/beryl/tls/server_name_certificate_spec.cr` "refuses a second ClientHello that names another server than the first (illegal_parameter)"; "refuses a second ClientHello that names a server when the first named none (illegal_parameter)"; `spec/beryl/tls/handshake_spec.cr` "refuses data after the first ClientHello in its record when it asks for another group (unexpected_message)"; `spec/beryl/tls/rfc8446_hello_and_key_share_limits_spec.cr` "accepts 1 share for the selected group and refuses 0 shares, 2 shares, early_data, unsolicited cookie, and changed random (illegal_parameter)" | same random, session id, suites, version, compression and extensions; exactly 1 key share, for the selected group; no early_data; no cookie the server did not send; else `illegal_parameter` | yes: 1 share accepted; 0 shares, 2 shares, early_data, unsolicited cookie and changed random refused (`illegal_parameter`) | [#106](https://github.com/amberframework/beryl/issues/106) (TLS-21) |
| Read the ClientHello key_share and check each share against supported_groups | RFC 8446 4.2.8 Key Share | `src/beryl/tls/messages/extension_codec.cr:102-117`; `src/beryl/tls/server_handshake.cr:443-447` | `spec/beryl/tls/rfc8446_hello_and_key_share_limits_spec.cr` "handles 0-byte client_shares via HelloRetryRequest, enforces the 65,535-byte client_shares codec bound, refuses 0-byte key_exchange (decode_error), and refuses duplicate or unlisted groups (illegal_parameter)" | client_shares<0..2^16-1> (65,535 bytes in the standalone codec; 65,533 bytes inside an enclosing 65,535-byte extension_data vector); key_exchange<1..2^16-1>; one share per group; each share's group listed in supported_groups; empty key_exchange is `decode_error`, a repeat or unlisted group `illegal_parameter` | yes: 0-byte client_shares triggers HRR; 65,531-byte key_exchange (65,535-byte client_shares) round-trips and 65,532 (65,536-byte vector) raises `ArgumentError`; 0-byte key_exchange refused (`decode_error`); duplicate & unlisted groups refused (`illegal_parameter`) | [#107](https://github.com/amberframework/beryl/issues/107) (TLS-22) |
| X25519 key share: exactly 32 bytes, not of small order | RFC 8446 4.2.8.2 ECDHE Parameters; RFC 7748 6.1 | `src/beryl/tls/handshake_randomness.cr:112-118` | `spec/beryl/tls/hybrid_key_exchange_spec.cr` "is refused by the server when the client's X25519 key is of small order"; `spec/beryl/tls/rfc8446_hello_and_key_share_limits_spec.cr` "accepts a 32-byte share and refuses 31-byte, 33-byte, and small-order shares (illegal_parameter)" | share length 32 (`Crypto::V1::X25519::KEY_BYTESIZE`); any other length or an all-zero shared secret is `illegal_parameter` | yes: 32-byte accepted; 31-byte, 33-byte, and all-zero small-order shares refused (`illegal_parameter`) | [#108](https://github.com/amberframework/beryl/issues/108) (TLS-23) |
| secp256r1 key share: a 65-byte uncompressed point on the curve | RFC 8446 4.2.8.2 ECDHE Parameters | `src/beryl/tls/handshake_randomness.cr:101-110,316-321` | none | length 65 and first byte 0x04; off-curve point; else `illegal_parameter` | no | [#109](https://github.com/amberframework/beryl/issues/109) (TLS-24) |
| secp384r1 key share: a 97-byte uncompressed point on the curve | RFC 8446 4.2.8.2 ECDHE Parameters | `src/beryl/tls/handshake_randomness.cr:101-110,333-355` | `spec/beryl/tls/secp384r1_key_exchange_spec.cr` "is taken by the server at 97 bytes and refused at 96 and 98"; "is taken by the client at 97 bytes and refused at 96 and 98"; "refuses the compressed form (49 bytes) and the 1-byte point at infinity on both sides"; "is refused by the server"; "is refused by the client"; Wycheproof `ecdh_secp384r1_ecpoint_test.json` through the exchange | length 97 (`Secp384r1Exchange::SHARE_BYTESIZE`) and first byte 0x04; off-curve point, (0, 0), a coordinate equal to p; else `illegal_parameter` | yes (97 accepted, 96 and 98 refused, on both sides) | |
| X25519MLKEM768 shares: client 1,216 bytes, server 1,120 bytes | draft-ietf-tls-ecdhe-mlkem 3; RFC 8446 4.2.8 Key Share | `src/beryl/tls/handshake_randomness.cr:139-140,150-153,168-176` | `spec/beryl/tls/hybrid_key_exchange_spec.cr` "is refused by the server when the client share is not 1,216 bytes"; "is refused by the client when the server share is not 1,120 bytes"; "negotiates X25519MLKEM768 with the defaults, in one round trip" | `HybridExchange::CLIENT_KEY_EXCHANGE_BYTESIZE` = 1,216; `SERVER_KEY_EXCHANGE_BYTESIZE` = 1,120; other lengths are `illegal_parameter` | yes: 1,215 and 1,217 refused, 1,216 accepted; 1,119 and 1,121 refused, 1,120 accepted | |
| MLKEM1024 shares: 1,568 bytes each way | draft-ietf-tls-mlkem 3; RFC 8446 4.2.8 Key Share | `src/beryl/tls/handshake_randomness.cr:237-238,254-257,268-276` | `spec/beryl/tls/mlkem1024_key_exchange_spec.cr` "refuses a client share of the wrong length with illegal_parameter"; "refuses a server share of the wrong length with illegal_parameter"; "gives both ends the same 32-byte secret from shares of 1,568 bytes" | `MLKEM1024Exchange::CLIENT_KEY_EXCHANGE_BYTESIZE` = 1,568; `SERVER_KEY_EXCHANGE_BYTESIZE` = 1,568; other lengths are `illegal_parameter` | yes: 1,567 and 1,569 refused, 1,568 accepted, both ways | |
| Read supported_groups, signature_algorithms and signature_algorithms_cert lists | RFC 8446 4.2.3 Signature Algorithms; 4.2.7 Supported Groups | `src/beryl/tls/messages/extension_codec.cr:46-52` | `spec/beryl/tls/rfc8446_psk_and_certificates_limits_spec.cr` "decodes 2 and 65,534 bytes and refuses 0, 1, 3, and 65,535 bytes (decode_error)" | named_group_list<2..2^16-1>; supported_signature_algorithms<2..2^16-2>; even length; 0 bytes or an odd length is `decode_error` | yes: 2 and 65,534 accepted; 0, 1, 3 and 65,535 refused (`decode_error`) | [#110](https://github.com/amberframework/beryl/issues/110) (TLS-25) |
| Read psk_key_exchange_modes and resume only with psk_dhe_ke | RFC 8446 4.2.9 Pre-Shared Key Exchange Modes | `src/beryl/tls/messages/extension_codec.cr:159-164`; `src/beryl/tls/server_handshake.cr:529-531` | `spec/beryl/tls/cnsa_2_profile_spec.cr` "asks for psk_dhe_ke alone (§9, §10) and sends no early_data extension (§12)"; `spec/beryl/tls/rfc8446_psk_and_certificates_limits_spec.cr` "decodes 1 and 255 bytes, refuses 0 bytes (decode_error), resumes with psk_dhe_ke, and falls back for psk_ke alone" | ke_modes<1..255>; empty is `decode_error`; psk_ke alone gives a full handshake | yes: 1 and 255 bytes resume; 0 bytes refused (`decode_error`); psk_ke alone gives full handshake | [#111](https://github.com/amberframework/beryl/issues/111) (TLS-26) |
| Read pre_shared_key identities and binders; require it last | RFC 8446 4.2.11 Pre-Shared Key Extension | `src/beryl/tls/messages/extension_codec.cr:220-237`; `src/beryl/tls/server_handshake.cr:362-366` | `spec/beryl/tls/rfc8446_psk_and_certificates_limits_spec.cr` "decodes minimum (7-byte identities, 33-byte binders) and 255-byte binder, refuses short fields (decode_error), and refuses mismatched counts or misplaced extension (illegal_parameter)" | identities<7..2^16-1>; identity<1..2^16-1>; binders<33..2^16-1>; PskBinderEntry<32..255>; identity count == binder count; pre_shared_key the last extension; bad lengths are `decode_error`, a count mismatch or a misplaced extension `illegal_parameter` | yes: 7/33/32/255 accepted; 6/32/31/0 refused (`decode_error`); count mismatch & misplaced extension refused (`illegal_parameter`) | [#112](https://github.com/amberframework/beryl/issues/112) (TLS-27) |
| Verify the selected PSK binder | RFC 8446 4.2.11.2 PSK Binder | `src/beryl/tls/server_handshake.cr:551-559` | `spec/beryl/tls/rfc8446_psk_and_certificates_limits_spec.cr` "resumes on a valid 32-byte binder, refuses 31 bytes (decode_error), skips 33 bytes (full handshake), and refuses a 1-bit flipped binder (decrypt_error)" | binder length == hash length (32 or 48); a binder that does not verify is `decrypt_error` | yes: 32-byte valid resumes, 31-byte refused (`decode_error`), 33-byte skipped (full handshake), 1-bit flip refused (`decrypt_error`) | [#113](https://github.com/amberframework/beryl/issues/113) (TLS-28) |
| Resume only a ticket whose age is within its lifetime | RFC 8446 4.6.1 New Session Ticket Message; 8.3 Freshness Checks | `src/beryl/tls/server_handshake.cr:544-547` | `spec/beryl/tls/handshake_spec.cr` "never resumes a ticket whose issue time is in the future"; `spec/beryl/tls/rfc8446_psk_and_certificates_limits_spec.cr` "resumes at age 0 ms and lifetime*1000 - 1 ms, and falls back to full handshake at -1 ms and lifetime*1000 ms" | 0 <= age_milliseconds < lifetime_seconds × 1000; outside gives a full handshake | yes: 0 ms and lifetime*1000 - 1 ms resume; -1 ms and lifetime*1000 ms fall back to full handshake | [#114](https://github.com/amberframework/beryl/issues/114) (TLS-29) |
| Read the cookie and refuse one the server did not send | RFC 8446 4.2.2 Cookie | `src/beryl/tls/messages/extension_codec.cr:192-197`; `src/beryl/tls/server_handshake.cr:396-398` | `spec/beryl/tls/rfc8446_psk_and_certificates_limits_spec.cr` "handles 1-byte and 65,535-byte cookies, refuses 0-byte cookie (decode_error), and refuses an unsolicited cookie (illegal_parameter)" | cookie<1..2^16-1>; empty is `decode_error`; an unsolicited cookie is `illegal_parameter` | yes: 1-byte (echoed) and 65,535-byte accepted; 0-byte refused (`decode_error`); 65,536-byte encode refused (`ArgumentError`); unsolicited cookie refused (`illegal_parameter`) | [#115](https://github.com/amberframework/beryl/issues/115) (TLS-30) |
| Read certificate_authorities | RFC 8446 4.2.4 Certificate Authorities | `src/beryl/tls/messages/extension_codec.cr:56-65` | `spec/beryl/tls/client_certificate_sending_spec.cr` "refuses an empty certificate_authorities list with decode_error"; `spec/beryl/tls/rfc8446_psk_and_certificates_limits_spec.cr` "decodes 3-byte (1-byte name) and 65,535-byte (65,533-byte name) lists, and refuses 0-byte, 2-byte, and empty-name entries (decode_error)" | authorities<3..2^16-1>; DistinguishedName<1..2^16-1>; shorter is `decode_error` | yes: 3 and 65,535 bytes accepted; 0, 2, and empty name refused (`decode_error`) | [#116](https://github.com/amberframework/beryl/issues/116) (TLS-31) |
| Server: name the client trust store's authorities while they fit | RFC 8446 4.2.4 Certificate Authorities; 4.3.2 Certificate Request | `src/beryl/tls/server_handshake.cr:249-255`; `src/beryl/tls/context.cr:508` | `spec/beryl/tls/client_certificate_spec.cr` "sends a CertificateRequest with an empty context, the schemes it verifies and its authorities' names"; `spec/beryl/tls/rfc8446_psk_and_certificates_limits_spec.cr` "sends certificate_authorities for 1 name and exact 16,384 bytes, and omits it for 0 bytes and 16,385 bytes" | `Context::Server#largest_certificate_authorities_bytesize` = 16,384; larger lists are left out | yes: 1 name and 16,384 bytes sent; 0 bytes and 16,385 bytes omitted | [#117](https://github.com/amberframework/beryl/issues/117) (TLS-32) |
| Read a Certificate message within the count and size limits | RFC 8446 4.4.2 Certificate | `src/beryl/tls/messages/handshake_messages.cr:213-232`; `src/beryl/tls/client_handshake.cr:143-145`; `src/beryl/tls/server_handshake.cr:266-268` | `spec/beryl/tls/rfc8446_psk_and_certificates_limits_spec.cr` "decodes 0..10 entries and 0..65,536-byte lists, refuses 0-byte cert_data (decode_error), and refuses 11 entries or 65,537 bytes (bad_certificate)" | `Limits#largest_certificate_count` = 10; `Limits#largest_certificate_chain_bytesize` = 65,536; cert_data<1..2^24-1>; over a limit is `bad_certificate`, empty cert_data `decode_error` | yes: 0, 1 and 10 entries & 0 and 65,536 bytes accepted; 0-byte cert_data refused (`decode_error`); 11 entries and 65,537 bytes refused (`bad_certificate`) | [#118](https://github.com/amberframework/beryl/issues/118) (TLS-33), [#119](https://github.com/amberframework/beryl/issues/119) (TLS-34) |
| Client: require a non-empty server Certificate with an empty request context | RFC 8446 4.4.2 Certificate; 4.4.2.4 Receiving a Certificate Message | `src/beryl/tls/client_handshake.cr:146-151` | `spec/beryl/tls/rfc8446_psk_and_certificates_limits_spec.cr` "accepts 0-byte context with 1 entry, refuses 0 entries (decode_error), and refuses 1-byte context (illegal_parameter)" | certificate_request_context length 0 (else `illegal_parameter`); entry count >= 1 (else `decode_error`) | yes: 0-byte context + 1 entry accepted; 0 entries refused (`decode_error`); 1-byte context refused (`illegal_parameter`) | [#120](https://github.com/amberframework/beryl/issues/120) (TLS-35) |
| Read a CertificateVerify signature of any length; an empty one fails to verify | RFC 8446 4.4.3 Certificate Verify | `src/beryl/tls/messages/handshake_messages.cr:283-289` | `spec/beryl/tls/client_certificate_spec.cr` "refuses an empty CertificateVerify signature (decrypt_error)"; `spec/beryl/tls/handshake_spec.cr` "refuses a CertificateVerify that does not verify (decrypt_error)" | signature<0..2^16-1> (the two-byte length sets the largest); empty is `decrypt_error` | yes: 0 refused with `decrypt_error`; a valid signature accepted | |
| Read Finished verify_data of exactly the hash length | RFC 8446 4.4.4 Finished | `src/beryl/tls/messages/handshake_messages.cr:317-320` | none | verify_data length == Hash.length (32 for SHA-256, 48 for SHA-384); else `decode_error` | no | [#121](https://github.com/amberframework/beryl/issues/121) (TLS-36) |
| Read KeyUpdate: one byte, 0 or 1, ending its record | RFC 8446 4.6.3 Key and Initialization Vector Update; 5.1 | `src/beryl/tls/messages/handshake_messages.cr:370-374`; `src/beryl/tls/socket.cr:526-536` | none | body length 1 (else `decode_error`); request 0 or 1 (else `illegal_parameter`); a KeyUpdate that does not end its record is `unexpected_message` | no | [#122](https://github.com/amberframework/beryl/issues/122) (TLS-37) |
| Bound KeyUpdates read per minute | RFC 8446 4.6.3 Key and Initialization Vector Update | `src/beryl/tls/socket.cr:646-656` | `spec/beryl/tls/handshake_spec.cr` "refuses more than 32 KeyUpdates in a minute" | `Limits#largest_key_update_count_per_minute` = 32; the 33rd is `unexpected_message` | partial: 33 refused; 32 accepted not asserted | [#123](https://github.com/amberframework/beryl/issues/123) (TLS-38) |
| Client: refuse a ticket lifetime over seven days; server: cap its own | RFC 8446 4.6.1 New Session Ticket Message | `src/beryl/tls/socket.cr:810-813`; `src/beryl/tls/server_handshake.cr:592`; `src/beryl/tls/session_ticket.cr:28-29` | none | ticket_lifetime <= 604,800 s (`SealedSessionState::LONGEST_LIFETIME_SECONDS`); over is `illegal_parameter`; 0 is not stored | no | [#124](https://github.com/amberframework/beryl/issues/124) (TLS-39) |
| Read NewSessionTicket fields | RFC 8446 4.6.1 New Session Ticket Message | `src/beryl/tls/messages/handshake_messages.cr:341-350` | `spec/beryl/tls/rfc8448_handshake_spec.cr` decodes the RFC 8448 ticket (valid input only) | ticket_nonce<0..255>; ticket<1..2^16-1>; extensions<0..2^16-2>; empty ticket is `decode_error` | no | [#125](https://github.com/amberframework/beryl/issues/125) (TLS-40) |
| Server: number of tickets sent per handshake | RFC 8446 4.6.1 New Session Ticket Message | `src/beryl/tls/context.cr:327,454-459` | `spec/beryl/tls/handshake_spec.cr` "refuses a ticket count over the most a server sends" | `Context::Server::LARGEST_SESSION_TICKET_COUNT` = 16; 0 to 16 allowed; else `ArgumentError` | partial: 17 and -1 refused, 0 accepted; 16 accepted not asserted | [#126](https://github.com/amberframework/beryl/issues/126) (TLS-41) |
| Server: ticket key of exactly 32 bytes | RFC 8446 4.6.1 New Session Ticket Message (ticket protection is the server's) | `src/beryl/tls/context.cr:442-445` | `spec/beryl/tls/cnsa_2_profile_spec.cr` sets 32-byte keys (valid input only) | key length 32; else `ArgumentError` | no | [#127](https://github.com/amberframework/beryl/issues/127) (TLS-42) |
| Server: send no tickets after a client chain over 32 KiB | RFC 8446 4.6.1 New Session Ticket Message (ticket<1..2^16-1>) | `src/beryl/tls/server_handshake.cr:590`; `src/beryl/tls/session_ticket.cr:21-24` | none | `SealedSessionState::LARGEST_PEER_CERTIFICATES_BYTESIZE` = 32,768 bytes of client certificates; over sends no ticket | no | [#128](https://github.com/amberframework/beryl/issues/128) (TLS-43) |
| Client: bounded session cache, each ticket used once | RFC 8446 C.4 Client Tracking Prevention | `src/beryl/tls/session_ticket.cr:133-154` | none | `SessionCache#largest_server_name_count` = 256; `largest_ticket_count_per_name` = 4; the oldest is dropped | no | [#129](https://github.com/amberframework/beryl/issues/129) (TLS-44) |
| HKDF-Expand-Label | RFC 8446 7.1 Key Schedule | `src/beryl/tls/key_schedule.cr:36-49` | `spec/beryl/tls/key_schedule_spec.cr` "builds the HkdfLabel of RFC 9846 §7.1 (RFC 8448 §3, the server handshake key and IV)" (valid input only) | label<7..255> including `tls13 ` (so the caller's label is at most 249 bytes); context<0..255>; over raises `ArgumentError` | no | [#130](https://github.com/amberframework/beryl/issues/130) (TLS-45) |
| Export keying material | RFC 8446 7.5 Exporters | `src/beryl/tls/key_schedule.cr:169-175`; `src/beryl/tls/socket.cr:118-123` | `spec/beryl/tls/handshake_spec.cr` "exports the same keying material on both ends" (valid input only) | length < 2^16 (HkdfLabel's uint16) and <= 255 × Hash.length (HKDF); label <= 249 bytes | no | [#131](https://github.com/amberframework/beryl/issues/131) (TLS-46) |
| Server: refuse 0-RTT, skipping refused early data within a budget | RFC 8446 4.2.10 Early Data Indication | `src/beryl/tls/record_layer.cr:374-378`; `src/beryl/tls/server_handshake.cr:517-520` | `spec/beryl/tls/record_layer_spec.cr` "skips refused 0-RTT records within the budget, then reads the next record that opens" | `Limits#largest_skipped_early_data_bytesize` = 16,384; a record over the budget left is `bad_record_mac` | partial: 1,000 bytes within 16,384 skipped, 2,000 over 1,000 refused; the exact edge not asserted | [#132](https://github.com/amberframework/beryl/issues/132) (TLS-47) |
| Close a handshake that passes its deadline | RFC 8446 (none; Beryl's own limit) | `src/beryl/tls/socket.cr:707-750`; `src/beryl/tls/limits.cr:23-24,46` | `spec/beryl/tls/handshake_spec.cr` "closes a connection whose handshake passes the deadline"; "ends a handshake at its deadline even when the client trickles bytes" | `Limits#handshake_timeout` = 10 s; expiry raises `HandshakeTimeout` | partial: expiry asserted; a handshake that completes inside a short deadline not asserted | [#133](https://github.com/amberframework/beryl/issues/133) (TLS-48) |
| Client: refuse EncryptedExtensions entries it did not offer or that have no place there | RFC 8446 4.3.1 Encrypted Extensions; 4.2 Extensions | `src/beryl/tls/client_handshake.cr:529-560` | none | an extension not offered is `unsupported_extension`; key_share, pre_shared_key, supported_versions, cookie, psk_key_exchange_modes, signature_algorithms(_cert), certificate_authorities, oid_filters, post_handshake_auth are `illegal_parameter` | no | [#134](https://github.com/amberframework/beryl/issues/134) (TLS-49) |

## RFC 6066: TLS Extensions, Server Name Indication

| Feature | RFC section | Source | Specs | Limits | Boundary-tested | Gap issue |
|---|---|---|---|---|---|---|
| Read server_name: one host_name of printable ASCII | RFC 6066 3 Server Name Indication | `src/beryl/tls/messages/extension_codec.cr:16-33` | `spec/beryl/tls/server_name_indication_spec.cr` "returns nil for an empty extension (server acknowledgment)"; "decodes the smallest (1 byte) and largest valid host_name lengths"; "refuses an empty server_name_list or an empty host_name (decode_error)"; "accepts bytes 0x21..0x7E and refuses 0x20 and 0x7F (decode_error)"; "skips unknown name types and refuses two host_name entries (illegal_parameter)"; "refuses truncated or trailing bytes (decode_error)" | server_name_list<1..2^16-1>; HostName<1..2^16-1>; at most one host_name (a second is `illegal_parameter`); bytes 0x21 to 0x7E (else `decode_error`) | yes: 1, 65,530 (65,531 refused at extension_data) and 65,532 (65,533 refused at server_name_list)-byte host names, 0x21/0x7E, empty list/name, 0x20/0x7F, duplicate host_name, truncated and trailing bytes asserted | [#135](https://github.com/amberframework/beryl/issues/135) (SNI-1) |
| Client: send the host name without a trailing dot, and no server_name for an IP address | RFC 6066 3 Server Name Indication | `src/beryl/tls/client_handshake.cr:439-442` | `spec/beryl/tls/handshake_spec.cr` "accepts the server's IP address when the client connects by address"; `spec/beryl/tls/server_name_indication_spec.cr` "sends a DNS hostname and strips a single trailing dot"; "omits server_name for IPv4, IPv6, and absent hostnames" | literal IPv4 and IPv6 addresses are not sent; one trailing dot is dropped | yes: DNS name, trailing-dot DNS name, IPv4, IPv6 and nil hostname asserted on the ClientHello wire bytes | [#136](https://github.com/amberframework/beryl/issues/136) (SNI-2) |
| Client: require the server's server_name acknowledgment to be empty | RFC 6066 3 Server Name Indication | `src/beryl/tls/client_handshake.cr:541-542` | `spec/beryl/tls/server_name_indication_spec.cr` "accepts an empty (0-byte) server_name acknowledgment"; "refuses a non-empty (1-byte) server_name acknowledgment (decode_error)" | extension_data length 0; else `decode_error` | yes: 0 bytes accepted, 1 byte refused with `decode_error` | [#137](https://github.com/amberframework/beryl/issues/137) (SNI-3) |
| Server: a certificate per server name, listed in lowercase without a trailing dot or wildcard | RFC 6066 3 Server Name Indication | `src/beryl/tls/context.cr:409-439` | `spec/beryl/tls/server_name_certificate_spec.cr` "refuses to list a name in uppercase, with a trailing dot, with a wildcard, or empty"; "matches a name in uppercase or with a trailing dot to its lowercase entry"; "raises unrecognized_name for an unlisted name or no name when refusing" | listed name non-empty, lowercase, no trailing `.`, no `*` (else `ArgumentError`); unlisted name is `unrecognized_name` when refusing | yes: each refused form and the accepted lowercase form asserted | |

## RFC 7301: TLS Application-Layer Protocol Negotiation

| Feature | RFC section | Source | Specs | Limits | Boundary-tested | Gap issue |
|---|---|---|---|---|---|---|
| Read a ProtocolNameList | RFC 7301 3.1 The Application-Layer Protocol Negotiation Extension | `src/beryl/tls/messages/extension_codec.cr:174-183` | `spec/beryl/tls/application_layer_protocol_negotiation_spec.cr` "decodes the smallest (1-byte name, 2-byte list) and largest (255-byte name, 65,535-byte list) valid values"; "refuses a protocol_name_list below 2 bytes or a 0-byte ProtocolName (decode_error)"; "refuses truncated or trailing bytes (decode_error)" | protocol_name_list<2..2^16-1>; ProtocolName<1..2^8-1>; shorter is `decode_error` | yes: 1-byte and 255-byte names, 2-byte and 65,535-byte lists, 0/1-byte lists, 0-byte name, truncated and trailing bytes asserted | [#138](https://github.com/amberframework/beryl/issues/138) (ALPN-1) |
| Context: refuse empty or over-255-byte ALPN protocol names | RFC 7301 3.1 The Application-Layer Protocol Negotiation Extension | `src/beryl/tls/context.cr:136-162` | `spec/beryl/tls/application_layer_protocol_negotiation_spec.cr` "accepts 1-byte and 255-byte names and an empty protocol list on client and server contexts"; "refuses an empty (0-byte) or 256-byte name on every setter without mutating the previous list" | ProtocolName<1..2^8-1>; 0 or >= 256 bytes raises `ArgumentError` | yes: 1-byte, 255-byte, empty list, 0-byte and 256-byte (ASCII and UTF-8) names asserted on all setters | [#143](https://github.com/amberframework/beryl/issues/143) (MISS-2) |
| Client: accept exactly one selected protocol, one it offered | RFC 7301 3.1 The Application-Layer Protocol Negotiation Extension | `src/beryl/tls/client_handshake.cr:545-550` | `spec/beryl/tls/application_layer_protocol_negotiation_spec.cr` "accepts exactly one offered protocol name"; "refuses an empty protocol_name_list (0 names, decode_error)"; "refuses two offered protocol names (illegal_parameter)"; "refuses one protocol name that the client did not offer (illegal_parameter)"; "refuses an ALPN extension when the client offered none (unsupported_extension)" | selected list count == 1, name in `list_of_alpn_protocols`; else `illegal_parameter` | yes: 1 offered, 0 names (`decode_error`), 2 offered (`illegal_parameter`), 1 unoffered (`illegal_parameter`), and unrequested ALPN (`unsupported_extension`) asserted | [#139](https://github.com/amberframework/beryl/issues/139) (ALPN-2) |
| Server: select by its own preference, or refuse with no_application_protocol | RFC 7301 3.2 Protocol Selection | `src/beryl/tls/server_handshake.cr:458-466,480-498` | `spec/beryl/tls/handshake_spec.cr` "negotiates ALPN by the server's preference"; "refuses a handshake with no ALPN protocol in common (no_application_protocol)"; `spec/beryl/tls/alpn_protocol_chooser_spec.cr` "refuses a client with no protocol in common with the chooser's list (no_application_protocol)" | no overlap is `no_application_protocol`; an empty server list negotiates none | yes: overlap and no overlap asserted (no size limit) | |

## RFC 8449: Record Size Limit Extension for TLS

| Feature | RFC section | Source | Specs | Limits | Boundary-tested | Gap issue |
|---|---|---|---|---|---|---|
| The limit this end announces | RFC 8449 4 The record_size_limit Extension | `src/beryl/tls/limits.cr:25-30,47,50-52` | `spec/beryl/tls/handshake_spec.cr` "refuses a limit outside 64 to 16,385"; `spec/beryl/tls/hybrid_key_exchange_spec.cr` "negotiates X25519MLKEM768 when both ends read records of at most 64 bytes"; `spec/beryl/tls/rfc8448_handshake_spec.cr` reads the default 16,385 from the ClientHello | `Limits#record_size_limit` 64 to 16,385 (`RecordProtection::LARGEST_INNER_PLAINTEXT_BYTESIZE`); else `ArgumentError` | yes: 63 and 16,386 refused; 64 and 16,385 used | |
| Read the peer's record_size_limit | RFC 8449 4 The record_size_limit Extension | `src/beryl/tls/messages/extension_codec.cr:206-212` | `spec/beryl/tls/hybrid_key_exchange_spec.cr` "negotiates X25519MLKEM768 when both ends read records of at most 64 bytes"; `spec/beryl/tls/handshake_spec.cr` "accepts a peer limit of 64 to 65,535 and refuses 63 (illegal_parameter)" | value >= 64; lower is `illegal_parameter` | yes | [#140](https://github.com/amberframework/beryl/issues/140) (RSL-1) |
| Write records no larger than the peer's limit allows | RFC 8449 4 The record_size_limit Extension | `src/beryl/tls/server_handshake.cr:467-471`; `src/beryl/tls/socket.cr:489-492`; `src/beryl/tls/record_layer.cr:233-257` | `spec/beryl/tls/record_layer_spec.cr` "splits data into records of at most 2^14 bytes, or the peer's record size limit"; `spec/beryl/tls/handshake_spec.cr` "sends this end's own limit both ways and keeps every record within the peer's"; `spec/beryl/tls/record_layer_spec.cr` "outgoing record size from the peer's record_size_limit (RFC 8449 §4)"; `spec/beryl/tls/handshake_spec.cr` "keeps every record within a peer limit of 64, the smallest" | content per record <= min(2^14, peer limit - 1) (`RecordLayer.largest_fragment_bytesize_within`, set into `RecordLayer#largest_outgoing_fragment_bytesize`) | yes | [#141](https://github.com/amberframework/beryl/issues/141) (RSL-2) |
| Refuse a protected record over this end's own limit before opening it | RFC 8449 4 The record_size_limit Extension | `src/beryl/tls/record_layer.cr:322-325`; `src/beryl/tls/socket.cr:493-496` | `spec/beryl/tls/record_layer_spec.cr` "refuses a protected record over its own record_size_limit before opening it (record_overflow)" | inner plaintext <= `RecordLayer#largest_incoming_inner_plaintext_bytesize`; over is `record_overflow` | yes: limit 200 refuses a 201-byte inner plaintext, limit 201 reads it | |

## RFC 8701: Applying GREASE to TLS Extensibility

| Feature | RFC section | Source | Specs | Limits | Boundary-tested | Gap issue |
|---|---|---|---|---|---|---|
| Client: draw six distinct GREASE values for suites, extensions, groups, key shares, versions and signature algorithms | RFC 8701 2 GREASE Values; 3 Client-Initiated Extension Points | `src/beryl/tls/client_handshake.cr:428-447,518-527` | `spec/beryl/tls/grease_values_spec.cr` "draws six distinct GREASE values from 16 equal random bytes, whatever the byte"; "can draw each of the 16 GREASE values first"; `spec/beryl/tls/hybrid_key_exchange_spec.cr` "leads signature_algorithms and signature_algorithms_cert with one GREASE value (RFC 8701 §2)" | 16 values 0x0A0A to 0xFAFA (`index × 0x1010 + 0x0A0A`); 6 drawn, distinct | yes: every one of the 16 values drawn; distinctness asserted | |

## FIPS 180-4 / RFC 6234: Secure Hash Standard (SHA-2)

SHA-224, SHA-256, SHA-384, SHA-512 and SHA-512/256 in `Beryl::Crypto::V1`, on the shared Merkle-Damgard core `BlockHashFunction`.

| Feature | RFC section | Source | Specs | Limits | Boundary-tested | Gap issue |
|---|---|---|---|---|---|---|
| Refuses a message longer than the length field can count (SHA-224/256, 64-byte blocks) | FIPS 180-4 5.1.1 SHA-1, SHA-224 and SHA-256 padding (message under 2^64 bits); RFC 6234 4.1 | `src/beryl/crypto/v1/block_hash_function.cr:24`, `src/beryl/crypto/v1/block_hash_function.cr:120-124` | `spec/beryl/crypto/hash_function_spec.cr` "refuses a message past 2^61 - 1 bytes with MessageTooLong"; "hashes the empty message and \"abc\"" | at most 2^61 - 1 bytes (`BlockHashFunction::MAXIMUM_MESSAGE_BYTESIZE`, raises `MessageTooLong`); smallest 0 bytes | yes (0 and 2^61 - 1 accepted, 2^61 refused with `MessageTooLong`; below 0 is unreachable) | |
| Refuses a message longer than the cap on the 128-byte-block family (SHA-384, SHA-512, SHA-512/256, SHA-512/224) | FIPS 180-4 5.1.2 SHA-384, SHA-512, SHA-512/t padding (message under 2^128 bits) | `src/beryl/crypto/v1/block_hash_function.cr:24`, `src/beryl/crypto/v1/block_hash_function.cr:120-124`, `src/beryl/crypto/v1/secure_hash_with_64_bit_words.cr:55-64` | `spec/beryl/crypto/hash_function_spec.cr` "refuses a message past 2^61 - 1 bytes with MessageTooLong"; "hashes the empty message and \"abc\"" | the same cap, 2^61 - 1 bytes (`MAXIMUM_MESSAGE_BYTESIZE`), stricter than the standard's 2^128 bits; the 16-byte length field is written by its own encoder | yes (0 and 2^61 - 1 accepted, 2^61 refused with `MessageTooLong` on SHA-384, SHA-512, SHA-512/256 and SHA-512/224; below 0 is unreachable) | [#144](https://github.com/amberframework/beryl/issues/144) (CRYPTO-1) |
| Pads at every length around a block boundary (0x80, zeros, bit length) | FIPS 180-4 5.1.1 and 5.1.2 Padding the Message | `src/beryl/crypto/v1/block_hash_function.cr:88-98`, `src/beryl/crypto/v1/block_hash_function.cr:149-166` | `spec/beryl/crypto/hash_function_spec.cr` "pads correctly at every message length around a block boundary"; `spec/beryl/crypto/cavp_secure_hash_spec.cr` "#{standard_name} passes every case of #{file_name_prefix}#{kind}.rsp" | length field 8 bytes (64-byte blocks) or 16 bytes (128-byte blocks); padding moves to a new block when fewer than length-field + 1 bytes remain | yes (every length 0 to 2 blocks + 1 checked against CAVP-pinned one-shot digests) | |
| Writes the digest only into a buffer of exactly the digest size | RFC 6234 6.1 (SHA-2 result size) | `src/beryl/crypto/v1/block_hash_function.cr:107-110`, `src/beryl/crypto/v1/block_hash_function.cr:149-152` | `spec/beryl/crypto/hash_function_spec.cr` "refuses an output buffer of the wrong size"; "reports its digest size and block size" | `DIGEST_SIZE` 28, 32, 48, 64 or 32 bytes; raises `OutputSizeMismatch` | yes (size - 1 and size + 1 refused with `OutputSizeMismatch`, size accepted, every hash) | |

## FIPS 202: SHA-3 Standard (SHA-3 and SHAKE)

SHA3-224, SHA3-256, SHA3-384, SHA3-512, SHAKE128 and SHAKE256 over the Keccak sponge.

| Feature | RFC section | Source | Specs | Limits | Boundary-tested | Gap issue |
|---|---|---|---|---|---|---|
| SHA-3 digest into a buffer of exactly the digest size | FIPS 202 6.1 SHA-3 Hash Functions | `src/beryl/crypto/v1/secure_hash3_function.cr:27-33` | `spec/beryl/crypto/v1/module_lattice_key_encapsulation_768_spec.cr` "writes a SHA-3 digest only into a buffer of exactly the digest size (FIPS 202 section 6.1)"; `spec/beryl/crypto/cavp_secure_hash3_spec.cr` "#{standard_name} passes every case of #{file_name_prefix}#{kind}.rsp" | digest 28, 32, 48 or 64 bytes; raises `OutputSizeMismatch` | yes (size - 1 and size + 1 refused with `OutputSizeMismatch`, exact size accepted for SHA3-224, SHA3-256, SHA3-384 and SHA3-512) | [#145](https://github.com/amberframework/beryl/issues/145) (CRYPTO-2) |
| SHAKE output of any non-negative length | FIPS 202 6.2 SHA-3 Extendable-Output Functions | `src/beryl/crypto/v1/extendable_output_function.cr:33-39` | `spec/beryl/crypto/v1/module_lattice_key_encapsulation_768_spec.cr` "accepts a 0-byte SHAKE output and refuses a negative output size (FIPS 202 section 6.2)"; `spec/beryl/crypto/cavp_secure_hash3_spec.cr` "#{standard_name} passes every case of #{file_name_prefix}VariableOut.rsp, reading the output in two parts" | output 0 bytes and up; negative raises `OutputSizeMismatch` | yes (0 bytes returns `Bytes.empty` and leaves the stream at byte 0, -1 refused with `OutputSizeMismatch` on SHAKE128 and SHAKE256; no upper bound) | [#146](https://github.com/amberframework/beryl/issues/146) (CRYPTO-3) |
| No input after output until reset | FIPS 202 4 The Sponge Construction | `src/beryl/crypto/v1/keccak_sponge.cr:45`, `src/beryl/crypto/v1/keccak_sponge.cr:79` | `spec/beryl/crypto/v1/module_lattice_key_encapsulation_768_spec.cr` "refuses input after output, until reset" | state rule, no size; raises `AbsorbAfterSqueeze` | yes (state rule, asserted with the exact error) | |

## RFC 2104: HMAC

`HMAC(D)` over every Beryl hash, including the compatibility SHA-1 and MD5.

| Feature | RFC section | Source | Specs | Limits | Boundary-tested | Gap issue |
|---|---|---|---|---|---|---|
| Hashes a key longer than the block, zero-pads a shorter one | RFC 2104 2 Definition of HMAC | `src/beryl/crypto/v1/hash_based_message_authentication_code.cr:86-98` | `spec/beryl/crypto/v1/hash_based_message_authentication_code_spec.cr` "hashes a key longer than the {{ names[0].id }} block and pads a shorter one (RFC 2104 section 2)"; "accepts an empty key and an empty message on {{ names[0].id }}"; `spec/beryl/crypto/rfc_vectors_spec.cr` "passes the seven HMAC-SHA-{{ hash[0].id }} cases" | key of any length; the block size B (64 or 128 bytes, `block_size`) decides hash-or-pad | yes (0 bytes, B bytes and B + 1 bytes asserted on every hash) | |
| Compares a full tag only at exactly the digest size, in constant time | RFC 2104 5 Truncated output (verification) | `src/beryl/crypto/v1/hash_based_message_authentication_code.cr:129-150` | `spec/beryl/crypto/v1/hash_based_message_authentication_code_spec.cr` "refuses a tag that is too short, too long or empty, even when its bytes are right"; "accepts the right tag" | tag `digest_size` bytes; any other length returns false | yes (0, L - 1 and L + 1 bytes return false, L returns true) | |
| Checks a truncated tag only at half the digest or more, and at 80 bits or more | RFC 2104 5 Truncated output ("not less than half the length of the hash output ... and not less than 80 bits") | `src/beryl/crypto/v1/hash_based_message_authentication_code.cr:29-31`, `src/beryl/crypto/v1/hash_based_message_authentication_code.cr:129-135` | `spec/beryl/crypto/v1/hash_based_message_authentication_code_spec.cr` "refuses to check under half the tag or under 80 bits (RFC 2104 section 5)"; "accepts the leading bytes only at the stated size"; `spec/beryl/crypto/wycheproof_spec.cr` "{{ file[1].id }} decides every case of {{ file[0].id }}_test.json as marked" (Wycheproof hmac_sha256_test.json at 16 and 32 bytes, hmac_sha1_test.json at 10 and 20 bytes) | `truncated_to_bytesize` from max(L / 2, 10) to L (`MINIMUM_TRUNCATED_TAG_BYTESIZE` = 10); outside raises `TruncatedTagTooShort` | yes (max(L / 2, 10) and L accepted, max(L / 2, 10) - 1 and L + 1 refused with exact `TruncatedTagTooShort` message on MD5, SHA-1, SHA-224, SHA-256, SHA-384, SHA-512, SHA-512/256 and SHA-512/224) | [#147](https://github.com/amberframework/beryl/issues/147) (CRYPTO-4) |

## RFC 5869: HKDF

`HKDF(D)` extract and expand over SHA-1 and SHA-2.

| Feature | RFC section | Source | Specs | Limits | Boundary-tested | Gap issue |
|---|---|---|---|---|---|---|
| Extract with a missing salt read as HashLen zeros | RFC 5869 2.2 Step 1: Extract | `src/beryl/crypto/v1/hash_based_key_derivation_function.cr:30-33` | `spec/beryl/crypto/v1/hash_based_key_derivation_function_spec.cr` "treats a missing salt as one hash output of zeros (RFC 5869 section 2.2)"; `spec/beryl/crypto/rfc_vectors_spec.cr` "passes the {{ hash[0].id }} cases: extract, expand and the combined call" | salt any length; PRK is HashLen bytes | yes (rule, not a size; asserted) | |
| Expand to at most 255 hash outputs | RFC 5869 2.3 Step 2: Expand (L <= 255*HashLen) | `src/beryl/crypto/v1/hash_based_key_derivation_function.cr:25`, `src/beryl/crypto/v1/hash_based_key_derivation_function.cr:39-53` | `spec/beryl/crypto/v1/hash_based_key_derivation_function_spec.cr` "accepts 0 through 255 hash outputs and refuses -1 and 255 * HashLen + 1 (RFC 5869 section 2.3)"; "refuses more than 255 hash outputs with DerivedKeyTooLong"; "refuses a negative size"; `spec/beryl/crypto/wycheproof_spec.cr` "{{ file[1].id }} decides every case of {{ file[0].id }}_test.json as marked" (hkdf_sha256/384/512_test.json at 8160/12240/16320 valid and +1 invalid) | L from 0 to 255 x HashLen (`MAXIMUM_BLOCK_COUNT` = 255): 5100, 8160, 12240, 16320 bytes; over raises `DerivedKeyTooLong`, negative raises `DerivedKeySizeIsNegative` | yes (0 returns `Bytes.empty`, 255 x HashLen accepted, -1 raises `DerivedKeySizeIsNegative` and 255 x HashLen + 1 raises `DerivedKeyTooLong` with exact messages on SHA-1, SHA-256, SHA-384 and SHA-512) | [#148](https://github.com/amberframework/beryl/issues/148) (CRYPTO-5) |

## RFC 8018: PBKDF2 (compatibility)

`Compatibility::PBKDF2(D)` on SHA-1, SHA-256 and SHA-512.

| Feature | RFC section | Source | Specs | Limits | Boundary-tested | Gap issue |
|---|---|---|---|---|---|---|
| Runs at least one iteration | RFC 8018 5.2 PBKDF2 (c, a positive integer) | `src/beryl/crypto/compatibility/password_based_key_derivation_function_2.cr:23-44` | `spec/beryl/crypto/compatibility/password_based_key_derivation_function_2_spec.cr` "refuses fewer than one iteration with IterationCountTooSmall"; `spec/beryl/crypto/rfc_vectors_spec.cr` "passes the five cases under one million iterations" (RFC 6070, c = 1) | c >= 1; 0 raises `IterationCountTooSmall`; no upper bound below `Int32::MAX` | yes (0 refused with `IterationCountTooSmall`, 1 accepted; the top is the Int32 range) | |
| Derives a key of any non-negative length | RFC 8018 5.2 PBKDF2 step 1 (dkLen <= (2^32 - 1) x hLen) | `src/beryl/crypto/compatibility/password_based_key_derivation_function_2.cr:40-42` | `spec/beryl/crypto/compatibility/password_based_key_derivation_function_2_spec.cr` "returns Bytes.empty for 0 bytes and refuses -1 with DerivedKeySizeIsNegative (RFC 8018 section 5.2)"; "refuses a negative size"; "returns a prefix of a longer key for a shorter request, across block boundaries" | dkLen 0 and up, negative raises `DerivedKeySizeIsNegative`; the RFC's top (about 2^37 bytes) is out of reach of an Int32 size | yes (0 returns `Bytes.empty`, -1 raises `DerivedKeySizeIsNegative` with exact message on SHA-1, SHA-256 and SHA-512; upper bound unreachable in Int32) | [#149](https://github.com/amberframework/beryl/issues/149) (CRYPTO-6) |

## NIST SP 800-38D / RFC 5116: AES-GCM

`V1::AESGCM` (`AdvancedEncryptionStandardInGaloisCounterMode`), portable and on AES/carry-less-multiply instructions.

| Feature | RFC section | Source | Specs | Limits | Boundary-tested | Gap issue |
|---|---|---|---|---|---|---|
| Takes a 128, 192 or 256-bit AES key | FIPS 197 5 (Nk = 4, 6, 8); SP 800-38D 5.1 | `src/beryl/crypto/v1/bitsliced_advanced_encryption_standard.cr:35-41`, `src/beryl/crypto/v1/advanced_encryption_standard_in_galois_counter_mode.cr:52-57` | `spec/beryl/crypto/v1/authenticated_encryption_spec.cr` "AES-GCM takes a 16, 24 or 32-byte key, a nonce of at least one byte and a standard tag size"; `spec/beryl/crypto/cavp_cipher_spec.cr` "AES-{{ key_bit_size }}-GCM encrypts every case of gcmEncryptExtIV{{ key_bit_size }}.rsp"; `spec/beryl/crypto/v1/aes_key_size_limits_spec.cr` "accepts 16, 24, and 32-byte keys across AESGCM, AESCBC, AESCTR, and round_count_for", "refuses 0, 15, 17, 23, 25, 31, and 33-byte keys with KeySizeMismatch and exact message across AESGCM, AESCBC, AESCTR, and round_count_for" | key 16, 24 or 32 bytes (`round_count_for`); others raise `KeySizeMismatch` | yes (16, 24, 32 accepted; 0, 15, 17, 23, 25, 31 and 33 refused with `KeySizeMismatch` and exact message) | |
| Takes a nonce of one byte or more | SP 800-38D 5.2.1.1 (1 <= len(IV) <= 2^64 - 1 bits) | `src/beryl/crypto/v1/advanced_encryption_standard_in_galois_counter_mode.cr:31-32`, `src/beryl/crypto/v1/advanced_encryption_standard_in_galois_counter_mode.cr:96-98` | `spec/beryl/crypto/v1/authenticated_encryption_spec.cr` "AES-GCM takes a 16, 24 or 32-byte key, a nonce of at least one byte and a standard tag size"; `spec/beryl/crypto/wycheproof_cipher_spec.cr` "{{ file[1].id }} decides every case of {{ file[0].id }}_test.json as marked" (aes_gcm_test.json: 8-bit IV valid) | nonce 1 byte and up (`NONCE_BYTESIZE` = 12 recommended); empty raises `NonceSizeMismatch`; the 2^64 - 1-bit top is out of reach of an Int32 size | yes (0 refused with `NonceSizeMismatch`, 1 byte accepted; top unreachable) | |
| Keeps a tag of 16, 15, 14, 13, 12, 8 or 4 bytes | SP 800-38D 5.2.1.2 Output Data (t = 128, 120, 112, 104, 96, 64, 32) | `src/beryl/crypto/v1/advanced_encryption_standard_in_galois_counter_mode.cr:34-36`, `src/beryl/crypto/v1/advanced_encryption_standard_in_galois_counter_mode.cr:52-56` | `spec/beryl/crypto/v1/authenticated_encryption_spec.cr` "AES-GCM takes a 16, 24 or 32-byte key, a nonce of at least one byte and a standard tag size" | `LIST_OF_TAG_BYTESIZES` = [16, 15, 14, 13, 12, 8, 4]; others raise `TagSizeNotSupported` | partial (16 accepted, 10 refused; 4 accepted, 3 refused, 17 refused, 11 refused are not asserted) | [#151](https://github.com/amberframework/beryl/issues/151) (CRYPTO-8) |
| Counter block increments its low 32 bits and wraps at 2^32 | SP 800-38D 6.2 Incrementing Function (inc32) | `src/beryl/crypto/v1/advanced_encryption_standard_in_galois_counter_mode.cr:100-114` | `spec/beryl/crypto/v1/authenticated_encryption_spec.cr` "wraps at 2^32 as SP 800-38D defines, matching a keystream computed block by block"; `spec/beryl/crypto/processor_cipher_instructions_spec.cr` "runs the AES-GCM counter across the end of its 32-bit word as the portable code does, on every path" | 32-bit counter word; len(P) <= 2^39 - 256 bits and len(A) <= 2^64 - 1 bits (SP 800-38D 5.2.1.1) are out of reach: a Crystal `Slice` holds at most 2^31 - 1 bytes | yes (wrap asserted on every path; the length tops are unreachable) | |
| Refuses a sealed message shorter than its tag (shared by every AEAD) | RFC 5116 2.2 Authenticated Decryption; RFC 8439 2.8 | `src/beryl/crypto/v1/authenticated_encryption.cr:125-133`, `src/beryl/crypto/v1/authenticated_encryption.cr:140-147`, `src/beryl/crypto/v1/authenticated_encryption.cr:168-171` | `spec/beryl/crypto/v1/authenticated_encryption_spec.cr` "accepts a sealed empty message of tag_bytesize bytes and refuses tag_bytesize - 1 bytes (RFC 5116 section 2.2)"; "refuses other associated data, another nonce and a truncated message"; "return the message for every length from 0 to 300 bytes" | sealed message at least `tag_bytesize` bytes (`FULL_TAG_BYTESIZE` = 16 by default); shorter returns nil / false and zeroes the buffer | yes (exactly `tag_bytesize` opens to `Bytes.empty` and `authentic?` is true; `tag_bytesize - 1` returns nil / false, wipes the `into:` buffer, and `authentic?` is false across every AEAD) | [#152](https://github.com/amberframework/beryl/issues/152) (CRYPTO-9) |

## RFC 8439: ChaCha20 and Poly1305

`V1::ChaCha20Poly1305` and the `ChaCha20StreamCipher` and `Poly1305OneTimeAuthenticator` it is built on (the last two are `:nodoc:`).

| Feature | RFC section | Source | Specs | Limits | Boundary-tested | Gap issue |
|---|---|---|---|---|---|---|
| Takes a 256-bit key | RFC 8439 2.8 AEAD Construction (key 256 bits) | `src/beryl/crypto/v1/authenticated_encryption_with_chacha20_and_poly1305.cr:21`, `src/beryl/crypto/v1/authenticated_encryption_with_chacha20_and_poly1305.cr:27-29` | `spec/beryl/crypto/v1/authenticated_encryption_spec.cr` "ChaCha20-Poly1305 takes a 32-byte key and a 12-byte nonce" | key 32 bytes (`KEY_BYTESIZE`); others raise `KeySizeMismatch` | yes (32 accepted; 31 and 33 refused with exact `KeySizeMismatch` message) | [#153](https://github.com/amberframework/beryl/issues/153) (CRYPTO-10) |
| Takes a 96-bit nonce | RFC 8439 2.8 AEAD Construction (nonce 96 bits) | `src/beryl/crypto/v1/authenticated_encryption_with_chacha20_and_poly1305.cr:22`, `src/beryl/crypto/v1/authenticated_encryption_with_chacha20_and_poly1305.cr:42-46` | `spec/beryl/crypto/v1/authenticated_encryption_spec.cr` "ChaCha20-Poly1305 takes a 32-byte key and a 12-byte nonce"; `spec/beryl/crypto/wycheproof_cipher_spec.cr` "{{ file[1].id }} decides every case of {{ file[0].id }}_test.json as marked" (chacha20_poly1305_test.json: 11 and 13-byte nonces invalid) | nonce 12 bytes (`NONCE_BYTESIZE`); others raise `NonceSizeMismatch` | yes (12 accepted; 11 and 13 refused with exact `NonceSizeMismatch` message on encrypt, decrypt, and authentic?) | [#154](https://github.com/amberframework/beryl/issues/154) (CRYPTO-11) |
| Keystream stops before the 32-bit block counter wraps | RFC 8439 2.4 The ChaCha20 Encryption Algorithm (32-bit counter); 2.8 (plaintext up to 2^38 - 64 bytes) | `src/beryl/crypto/v1/chacha20_stream_cipher.cr:16-18`, `src/beryl/crypto/v1/chacha20_stream_cipher.cr:66-73`, `src/beryl/crypto/v1/chacha20_with_vector_instructions.cr:674-679` | `spec/beryl/crypto/processor_cipher_instructions_spec.cr` "runs the ChaCha20 keystream across the end of the 32-bit block counter as the portable code does" | at most (2^32 - initial_counter) x 64 bytes from `initial_counter`; over raises `MessageTooLong`. The AEAD's 2^38 - 64-byte plaintext and 2^64 - 1-byte AAD tops are out of reach of an Int32 size | yes (0 and 64 x blocks left accepted, 64 x blocks left + 1 raises exact `MessageTooLong` on both portable and vector paths) | [#155](https://github.com/amberframework/beryl/issues/155) (CRYPTO-12) |
| Poly1305 one-time key of 32 bytes, 16-byte tag | RFC 8439 2.5 The Poly1305 Algorithm | `src/beryl/crypto/v1/poly1305_one_time_authenticator.cr:66`, `src/beryl/crypto/v1/poly1305_one_time_authenticator.cr:153` | `spec/beryl/crypto/rfc_cipher_vectors_spec.cr` "Poly1305 reduces correctly in the seven edge cases of Appendix A.3"; "Poly1305 authenticates the message of section 2.5.2" | key 32 bytes, tag 16 bytes; internal (`:nodoc:`), called only with derived 32-byte keys | yes (internal; arithmetic edge cases of Appendix A.3 asserted, sizes fixed by the caller) | |

## draft-irtf-cfrg-xchacha-03: XChaCha20-Poly1305

`V1::XChaCha20Poly1305`, HChaCha20 subkey plus ChaCha20-Poly1305.

| Feature | RFC section | Source | Specs | Limits | Boundary-tested | Gap issue |
|---|---|---|---|---|---|---|
| Takes a 256-bit key | draft-irtf-cfrg-xchacha-03 2.3 AEAD_XChaCha20_Poly1305 | `src/beryl/crypto/v1/authenticated_encryption_with_extended_nonce_chacha20_and_poly1305.cr:21`, `src/beryl/crypto/v1/authenticated_encryption_with_extended_nonce_chacha20_and_poly1305.cr:27-29` | `spec/beryl/crypto/v1/authenticated_encryption_spec.cr` "XChaCha20-Poly1305 takes a 32-byte key and a 24-byte nonce"; `spec/beryl/crypto/v1/xchacha20_poly1305_limits_spec.cr` "accepts a 32-byte key and round-trips short and multi-block plaintexts", "refuses 0, 31, and 33-byte keys with KeySizeMismatch and the exact error message" | key 32 bytes (`KEY_BYTESIZE`); others raise `KeySizeMismatch` | yes (32 accepted; 0, 31 and 33 refused with `KeySizeMismatch` and exact message) | |
| Takes a 192-bit nonce; its first 16 bytes feed HChaCha20 | draft-irtf-cfrg-xchacha-03 2.2 HChaCha20, 2.3 | `src/beryl/crypto/v1/authenticated_encryption_with_extended_nonce_chacha20_and_poly1305.cr:22`, `src/beryl/crypto/v1/authenticated_encryption_with_extended_nonce_chacha20_and_poly1305.cr:42-46`, `src/beryl/crypto/v1/authenticated_encryption_with_extended_nonce_chacha20_and_poly1305.cr:104-114` | `spec/beryl/crypto/v1/authenticated_encryption_spec.cr` "XChaCha20-Poly1305 takes a 32-byte key and a 24-byte nonce"; `spec/beryl/crypto/rfc_cipher_vectors_spec.cr` "HChaCha20 derives the subkey of section 2.2.1"; `spec/beryl/crypto/v1/xchacha20_poly1305_limits_spec.cr` "accepts a 24-byte nonce across every entry point", "refuses 0, 23, and 25-byte nonces with NonceSizeMismatch and the exact error message across every entry point" | nonce 24 bytes (`NONCE_BYTESIZE`); others raise `NonceSizeMismatch`; HChaCha20 input 16 bytes (`SUBKEY_NONCE_BYTESIZE`) | yes (24 accepted; 0, 23 and 25 refused with `NonceSizeMismatch` and exact message across `encrypt`, `decrypt` and `authentic?`) | |

## NIST SP 800-38A / RFC 5652 6.3: AES-CBC with PKCS #7 padding (compatibility)

`Compatibility::AESCBC`, kept for formats that already use it.

| Feature | RFC section | Source | Specs | Limits | Boundary-tested | Gap issue |
|---|---|---|---|---|---|---|
| Takes a 128, 192 or 256-bit AES key | FIPS 197 5; SP 800-38A 6.2 | `src/beryl/crypto/v1/bitsliced_advanced_encryption_standard.cr:35-41`, `src/beryl/crypto/compatibility/advanced_encryption_standard_in_cipher_block_chaining_mode.cr:36-38` | `spec/beryl/crypto/compatibility/advanced_encryption_standard_in_cipher_block_chaining_mode_spec.cr` "raises KeySizeMismatch for a key that is not 16, 24 or 32 bytes"; "return the message for every length from 0 to 100 bytes and every key size"; `spec/beryl/crypto/v1/aes_key_size_limits_spec.cr` "accepts 16, 24, and 32-byte keys across AESGCM, AESCBC, AESCTR, and round_count_for", "refuses 0, 15, 17, 23, 25, 31, and 33-byte keys with KeySizeMismatch and exact message across AESGCM, AESCBC, AESCTR, and round_count_for" | key 16, 24 or 32 bytes; others raise `KeySizeMismatch` | yes (16, 24, 32 accepted; 0, 15, 17, 23, 25, 31 and 33 refused with `KeySizeMismatch` and exact message) | |
| Takes a 16-byte initialization vector | SP 800-38A 6.2 The Cipher Block Chaining Mode | `src/beryl/crypto/compatibility/advanced_encryption_standard_in_cipher_block_chaining_mode.cr:245-251` | `spec/beryl/crypto/compatibility/advanced_encryption_standard_in_cipher_block_chaining_mode_spec.cr` "raises NonceSizeMismatch for an initialization vector that is not 16 bytes" | IV 16 bytes (`BLOCK_BYTESIZE`); others raise `NonceSizeMismatch` | yes (16 accepted, 15 and 17 refused with exact `NonceSizeMismatch` message on encrypt, decrypt, and streaming) | [#158](https://github.com/amberframework/beryl/issues/158) (CRYPTO-15) |
| Decrypts only whole blocks, at least one | SP 800-38A 6.2; RFC 5652 6.3 Content-encryption Process | `src/beryl/crypto/compatibility/advanced_encryption_standard_in_cipher_block_chaining_mode.cr:138-160` | `spec/beryl/crypto/compatibility/advanced_encryption_standard_in_cipher_block_chaining_mode_spec.cr` "returns nil for an empty ciphertext and for one that is not whole blocks" | ciphertext a positive multiple of 16 bytes; otherwise nil | yes (16 and 32 accepted; 0, 15, 17, 31 and 33 return nil) | [#159](https://github.com/amberframework/beryl/issues/159) (CRYPTO-16) |
| Removes PKCS #7 padding of 1 to 16 bytes, in constant time | RFC 5652 6.3 (padding of 1 to k bytes, each the pad length) | `src/beryl/crypto/compatibility/advanced_encryption_standard_in_cipher_block_chaining_mode.cr:201-216` | `spec/beryl/crypto/compatibility/advanced_encryption_standard_in_cipher_block_chaining_mode_spec.cr` "returns the padding size for each of the sixteen well-formed paddings"; "returns 0 for a last byte of 0 and for every last byte over 16"; "returns 0 when any byte inside the padding differs"; `spec/beryl/crypto/wycheproof_cipher_spec.cr` "AES-CBC with PKCS#7 decides every case of aes_cbc_pkcs5_test.json as marked" | pad length 1 to 16; 0 or 17 and up gives 0 (refused) | yes (1 and 16 accepted, 0 and 17 refused) | |

## RFC 7748: X25519

`V1::X25519` (`DiffieHellmanOverCurve25519`). X448 is not implemented (RFC 7748 offers it as a second curve; nothing in Beryl requires it).

| Feature | RFC section | Source | Specs | Limits | Boundary-tested | Gap issue |
|---|---|---|---|---|---|---|
| Takes 32-byte public and private keys; every 32-byte public value accepted | RFC 7748 5 The X25519 and X448 Functions | `src/beryl/crypto/v1/diffie_hellman_over_curve25519.cr:36-44`, `src/beryl/crypto/v1/diffie_hellman_over_curve25519.cr:70-75` | `spec/beryl/crypto/published_public_key_vectors_spec.cr` "computes both scalar multiplications of section 5.2"; `spec/beryl/crypto/v1/public_key_spec.cr` "accepts 32-byte all-zero and all-0xff public keys", "refuses 0, 31, and 33-byte public keys with KeySizeMismatch and the exact error message", "accepts 32-byte all-zero and all-0xff private keys and derives a matching shared secret", "refuses 0, 31, and 33-byte private keys with KeySizeMismatch and the exact error message" | public and private key 32 bytes (`KEY_BYTESIZE`); others raise `KeySizeMismatch` | yes (public and private keys: 32 accepted; 0, 31 and 33 refused with `KeySizeMismatch` and exact message) | |
| Clamps the scalar and masks the top bit of u | RFC 7748 5 (decodeScalar25519, decodeUCoordinate) | `src/beryl/crypto/v1/diffie_hellman_over_curve25519.cr:77-90` | `spec/beryl/crypto/published_public_key_vectors_spec.cr` "computes both scalar multiplications of section 5.2"; "matches the iteration of section 5.2 after 1 and 1,000 steps"; `spec/beryl/crypto/wycheproof_public_key_spec.cr` "X25519 decides every case of x25519_test.json as marked" | rule, not a size | yes (vectors include non-canonical u and high-bit cases) | |
| Refuses the all-zero shared secret of a small-order point | RFC 7748 6.1 Curve25519 (all-zero check); RFC 8446 7.4.2 | `src/beryl/crypto/v1/diffie_hellman_over_curve25519.cr:83-91` | `spec/beryl/crypto/v1/public_key_spec.cr` "refuses the all-zero shared secret of a point of small order"; `spec/beryl/crypto/wycheproof_public_key_spec.cr` "X25519 decides every case of x25519_test.json as marked" | all-zero result returns nil and is wiped | yes (rule; the zero point and Wycheproof's small-order points asserted) | |

## RFC 8032: Ed25519

`V1::Ed25519` (`EdwardsCurveSignaturesOverCurve25519`) on `Edwards25519Group`. Ed448 is not implemented.

| Feature | RFC section | Source | Specs | Limits | Boundary-tested | Gap issue |
|---|---|---|---|---|---|---|
| Takes a 32-byte public key | RFC 8032 5.1.5 Key Generation (public key 32 octets); 5.1.3 Decoding | `src/beryl/crypto/v1/edwards_curve_signatures_over_curve25519.cr:39-45` | `spec/beryl/crypto/v1/ed25519_limits_spec.cr` "accepts a valid 32-byte public key and verifies a signature", "refuses 0, 31, and 33-byte public keys with InvalidPublicKey and exact message" | public key 32 bytes (`PUBLIC_BYTESIZE`); others raise `InvalidPublicKey` | yes (32 accepted; 0, 31 and 33 refused with `InvalidPublicKey` and exact message) | |
| Refuses a public key whose y is not below p, or whose x cannot be recovered | RFC 8032 5.1.3 Decoding, steps 1 to 4 | `src/beryl/crypto/v1/edwards25519_group.cr:113-131`, `src/beryl/crypto/v1/edwards25519_group.cr:137-143` | `spec/beryl/crypto/v1/public_key_spec.cr` "refuses a public key that is not a point"; "refuses a public key whose y is not below p"; `spec/beryl/crypto/v1/ed25519_limits_spec.cr` "accepts public key y = 0, y = 1, and y = p - 1 with sign bit 0", "refuses y = p, y = p + 1, and x = 0 with sign bit set with InvalidPublicKey and exact message" | y < p = 2^255 - 19 (`canonical_y?`); x = 0 with the sign bit set refused | yes (y = 0, 1 and p - 1 accepted; y = p, y = p + 1 and x = 0 with sign bit set refused with `InvalidPublicKey` and exact message) | |
| Takes a 64-byte signature | RFC 8032 5.1.6 Sign (64-octet signature); 5.1.7 Verify | `src/beryl/crypto/v1/edwards_curve_signatures_over_curve25519.cr:28`, `src/beryl/crypto/v1/edwards_curve_signatures_over_curve25519.cr:61-62` | `spec/beryl/crypto/v1/public_key_spec.cr` "refuses signatures of the wrong length"; `spec/beryl/crypto/wycheproof_public_key_spec.cr` "Ed25519 decides every case of ed25519_test.json as marked" (63 and 65-byte signatures invalid, 64 valid) | signature 64 bytes (`SIGNATURE_BYTESIZE`); others return false | yes (63 and 65 return false, 64 verifies) | |
| Refuses S not below L | RFC 8032 5.1.7 Verify, step 1 (0 <= S < L) | `src/beryl/crypto/v1/edwards_curve_signatures_over_curve25519.cr:66`, `src/beryl/crypto/v1/edwards25519_group.cr:315-322` | `spec/beryl/crypto/v1/public_key_spec.cr` "refuses a signature whose S is not below L"; `spec/beryl/crypto/wycheproof_public_key_spec.cr` "Ed25519 decides every case of ed25519_test.json as marked"; `spec/beryl/crypto/v1/ed25519_limits_spec.cr` "accepts canonical S = 0 and S = L - 1", "refuses non-canonical S = L, S = L + 1, and S + L" | S < L = 2^252 + 27742317777372353535851937790883648493 (`GROUP_ORDER`, `Scalar.canonical?`) | yes (S = 0 and L - 1 canonical and verify; S = L, L + 1 and S + L refused) | |
| Takes a 32-byte private key (seed) | RFC 8032 5.1.5 Key Generation (32 octets) | `src/beryl/crypto/v1/edwards_curve_signatures_over_curve25519.cr:98-101` | `spec/beryl/crypto/v1/ed25519_limits_spec.cr` "accepts a 32-byte private key seed and signs messages", "refuses 0, 31, and 33-byte seeds with KeySizeMismatch and exact message" | seed 32 bytes (`SEED_BYTESIZE`); others raise `KeySizeMismatch` | yes (32 accepted; 0, 31 and 33 refused with `KeySizeMismatch` and exact message) | |

## FIPS 186-5 / SEC 1 / RFC 6979: ECDSA and ECDH on P-256 and P-384

`V1::P256` and `V1::P384`, both made by `define_prime_order_curve_keys` and `define_prime_order_curve_arithmetic`.

| Feature | RFC section | Source | Specs | Limits | Boundary-tested | Gap issue |
|---|---|---|---|---|---|---|
| Takes a private key of exactly the field size | SEC 1 2.3.7 Integer-to-Octet-String; FIPS 186-5 6.2 | `src/beryl/crypto/v1/prime_order_curve_keys.cr:122-125` | `spec/beryl/crypto/v1/public_key_spec.cr` "accepts a 32-byte private key and refuses 0, 31, and 33 bytes (SEC 1 §2.3.7, #165)"; "accepts a 48-byte private key and refuses 0, 47, and 49 bytes (SEC 1 §2.3.7, #165)" | 32 bytes (P-256), 48 bytes (P-384) (`BYTESIZE`); others raise `KeySizeMismatch` | yes (P-256 32 accepted, 0, 31 and 33 refused; P-384 48 accepted, 0, 47 and 49 refused with exact `KeySizeMismatch`) | |
| Takes a private scalar d in [1, n - 1] | FIPS 186-5 6.2.1 Key Pair Generation (1 <= d <= n - 1); SEC 1 3.2.1 | `src/beryl/crypto/v1/prime_order_curve_keys.cr:113-128` | `spec/beryl/crypto/v1/public_key_spec.cr` "accepts private scalar d = 1 and d = n - 1 and refuses 0, n, and n + 1 (FIPS 186-5 §6.2.1, #166)" | d from 1 to n - 1 (`GROUP_ORDER`); others raise `InvalidPrivateKey` | yes (P-256 and P-384: d = 1 and n - 1 accepted yielding G and -G; 0, n and n + 1 refused with exact `InvalidPrivateKey`) | |
| Decodes a SEC 1 point only at its exact length | SEC 1 2.3.4 Octet-String-to-Elliptic-Curve-Point Conversion | `src/beryl/crypto/v1/prime_order_curve_arithmetic.cr:970-981`, `src/beryl/crypto/v1/prime_order_curve_keys.cr:26-30` | `spec/beryl/crypto/v1/public_key_spec.cr` "accepts 65-byte uncompressed and 33-byte compressed points and refuses one step outside (SEC 1 §2.3.4, #167)"; "accepts 97-byte uncompressed and 49-byte compressed points and refuses one step outside (SEC 1 §2.3.4, #167)" | uncompressed 65 / 97 bytes, compressed 33 / 49 bytes (1 + 2 x `BYTESIZE`, 1 + `BYTESIZE`); other lengths and the 1-byte infinity raise `InvalidPublicKey` | yes (P-256 65/33 accepted, 0, 1, 64, 66, 32, 34 and hybrid prefixes refused; P-384 97/49 accepted, 0, 1, 96, 98, 48, 50 and hybrid prefixes refused with exact `InvalidPublicKey`) | |
| Refuses a coordinate not below p, a point off the curve, the point at infinity | SEC 1 2.3.4 steps 2.3 and 3.3; SEC 1 3.2.2.1 Public Key Validation | `src/beryl/crypto/v1/prime_order_curve_arithmetic.cr:983-1004` | `spec/beryl/crypto/v1/public_key_spec.cr` "accepts valid coordinates including x = 0 and refuses x = p, y = p, compressed x = p, off-curve, and (0, 0) (SEC 1 §2.3.4, #168)"; "accepts the largest reachable field coordinates (P-256 x = p - 3, y = p - 1; P-384 x = p - 1, y = p - 1) and smallest y = 1 (SEC 1 §2.3.4, #168)"; `spec/beryl/crypto/published_public_key_vectors_spec.cr` "{{ curve[0].id }}: decides every PKV.rsp public key as marked" | x, y < p (`FIELD_PRIME`); y^2 = x^3 - 3x + b | yes (both curves: smallest x = 0 and y = 1 accepted [y = 0 unreachable on prime-order curves], largest reachable x = p - 3 [p - 1 and p - 2 nonresidues] / y = p - 1 on P-256 and x = p - 1 / y = p - 1 on P-384 accepted; x = p, y = p, compressed x = p, off-curve and (0, 0) refused with exact `InvalidPublicKey`) | |
| Refuses r or s outside [1, n - 1] before verifying | FIPS 186-5 6.4.2 ECDSA Signature Verification, step 1; SEC 1 4.1.4 step 1 | `src/beryl/crypto/v1/prime_order_curve_keys.cr:68-76` | `spec/beryl/crypto/v1/public_key_spec.cr` "verifies signatures at accepted edges (s = 1, s = n - 1, and twin n - s) and refuses r or s in {0, n, n + 1} in both FixedWidth and DER (FIPS 186-5 §6.4.2, #169)"; "verifies a P-384 signature with r = n - 1 and s in {1, n - 1} in both FixedWidth and DER (FIPS 186-5 §6.4.2, #169)"; `spec/beryl/crypto/wycheproof_public_key_spec.cr` "{{ file[3].id }} decides every case of {{ file[0].id }}.json as marked"; `spec/beryl/crypto/published_public_key_vectors_spec.cr` "{{ curve[0].id }}: decides every SigVer.rsp case as marked" | r, s from 1 to n - 1 (`GROUP_ORDER`); else false | yes (P-256 and P-384 in both FixedWidth and DER: valid (r, s), twin (r, n - s), s = 1, s = n - 1 and P-384 r = n - 1 verify true; r or s in {0, n, n + 1} return false) | |
| Fixed-width (IEEE P1363) signature of exactly 2 x field size | IEEE 1363 / RFC 7518 3.4 (r \|\| s, each the order's size) | `src/beryl/crypto/v1/elliptic_curve_signature_encoding.cr:23-27` | `spec/beryl/crypto/v1/public_key_spec.cr` "signs, verifies and agrees in both encodings"; `spec/beryl/crypto/wycheproof_public_key_spec.cr` "{{ file[3].id }} decides every case of {{ file[0].id }}.json as marked" (p1363 files: 62 and 66 / 94 and 98-byte invalid) | 64 bytes (P-256), 96 bytes (P-384); others false | partial (64 / 96 accepted, 62 and 66 / 94 and 98 refused; 63 and 65 / 95 and 97 are not asserted) | [#170](https://github.com/amberframework/beryl/issues/170) (CRYPTO-27) |
| Reads strict DER: short-form lengths, minimal positive INTEGERs, nothing trailing | RFC 3279 2.2.3 ECDSA Signature Algorithm; ITU-T X.690 8.1.3 and 10.1 | `src/beryl/crypto/v1/elliptic_curve_signature_encoding.cr:29-62` | `spec/beryl/crypto/v1/public_key_spec.cr` "refuses DER that is not strict"; `spec/beryl/crypto/wycheproof_public_key_spec.cr` "{{ file[3].id }} decides every case of {{ file[0].id }}.json as marked" (ecdsa_secp256r1_sha256_test.json, ecdsa_secp384r1_sha384_test.json) | SEQUENCE content 0 to 0x7F bytes (short form; 0x80 and up refused); INTEGER length 1 to 0x7F; at most `BYTESIZE` digits after one leading zero; no trailing byte | partial (long form and a trailing byte refused; the INTEGER of BYTESIZE + 1 digits, a zero-length INTEGER and the largest short-form length are covered only inside Wycheproof's mixed cases, with no spec naming the edge) | [#171](https://github.com/amberframework/beryl/issues/171) (CRYPTO-28) |
| Deterministic nonce | RFC 6979 3.2 Generation of k | `src/beryl/crypto/v1/prime_order_curve_keys.cr:133-180`, `src/beryl/crypto/v1/deterministic_signature_nonce.cr:1-63` | `spec/beryl/crypto/published_public_key_vectors_spec.cr` "signs every P-256 case of appendix A.2.5 with the published nonce and signature"; "derives every P-384 nonce of appendix A.2.6 and verifies each signature"; `spec/beryl/crypto/v1/public_key_spec.cr` "signs the same digest the same way twice (RFC 6979)" | rule, not a size | yes (published vectors) | |

## RFC 8017: RSA (PKCS #1 v2.2)

`V1::RSA` public and private keys: PKCS #1 v1.5 and PSS signatures, OAEP encryption.

| Feature | RFC section | Source | Specs | Limits | Boundary-tested | Gap issue |
|---|---|---|---|---|---|---|
| Public key modulus of 2,048 to 8,192 bits, odd | RFC 8017 3.1 RSA Public Key (Beryl policy floor 2,048) | `src/beryl/crypto/v1/rivest_shamir_adleman/public_key.cr:13-14`, `src/beryl/crypto/v1/rivest_shamir_adleman/public_key.cr:71-83` | `spec/beryl/crypto/v1/rivest_shamir_adleman_spec.cr` "refuses moduli under 2,048 bits, over 8,192 bits, and even moduli"; `spec/beryl/crypto/wycheproof_rsa_spec.cr` "PKCS #1 v1.5 verification decides every case of #{file_name} as marked" (rsa_signature_8192_*.json) | `SMALLEST_MODULUS_BIT_COUNT` 2,048, `LARGEST_MODULUS_BIT_COUNT` 8,192; at most 1,025 bytes; else `KeySizeNotSupported` | yes (2,048, 8,192 and 1,025-byte leading-0x00 8,192 accepted; 2,047, 8,193, 1,026 bytes and even refused with exact `KeySizeNotSupported` messages) | [#172](https://github.com/amberframework/beryl/issues/172) (CRYPTO-29) |
| Private key modulus of 2,048 to 4,096 bits | RFC 8017 3.2 RSA Private Key (Beryl policy) | `src/beryl/crypto/v1/rivest_shamir_adleman/private_key.cr:22-23`, `src/beryl/crypto/v1/rivest_shamir_adleman/private_key.cr:68` | `spec/beryl/crypto/v1/rivest_shamir_adleman_spec.cr` "refuses a modulus over 4,096 bits" | 2,048 to 4,096 bits; else `KeySizeNotSupported` | yes (2,048 and 4,096 accepted; 2,047, 4,097 and 514 bytes refused with exact `KeySizeNotSupported` messages) | [#173](https://github.com/amberframework/beryl/issues/173) (CRYPTO-30) |
| Public exponent odd, 3 to 2^32 - 1 | RFC 8017 3.1 (3 <= e <= n - 1); Beryl caps at 2^32 - 1 | `src/beryl/crypto/v1/rivest_shamir_adleman/public_key.cr:15-16`, `src/beryl/crypto/v1/rivest_shamir_adleman/public_key.cr:86-99` | `spec/beryl/crypto/v1/rivest_shamir_adleman_spec.cr` "refuses public exponents that are even, under 3, or over 2^32 - 1"; "takes the public exponent as bytes or as an integer" | `SMALLEST_PUBLIC_EXPONENT` 3, `LARGEST_PUBLIC_EXPONENT` 0xFFFF_FFFF, odd; over 64 bits refused; else `PublicExponentNotSupported` | yes (3 and 2^32 - 1 accepted as integer and bytes; 0, 1, 2, 65,536, 2^32, 2^32 + 1 and 9 bytes refused with exact `PublicExponentNotSupported` messages) | [#174](https://github.com/amberframework/beryl/issues/174) (CRYPTO-31) |
| Signature exactly k bytes (PKCS #1 v1.5 and PSS verify) | RFC 8017 8.2.2 RSASSA-PKCS1-V1_5-VERIFY step 1; 8.1.2 RSASSA-PSS-VERIFY step 1 | `src/beryl/crypto/v1/rivest_shamir_adleman/public_key.cr:117-123`, `src/beryl/crypto/v1/rivest_shamir_adleman/public_key.cr:129-145`, `src/beryl/crypto/v1/rivest_shamir_adleman/public_key.cr:173-174` | `spec/beryl/crypto/v1/rivest_shamir_adleman_spec.cr` "returns false, without raising, for a signature of the wrong size, out of range or altered"; "returns false, without raising, for a malformed signature or a negative salt size" | length k = `modulus_bytesize`; other lengths false | yes (k verifies; k - 1, k + 1 with leading/trailing 0x00, and 0 return false for both PKCS #1 v1.5 and PSS) | [#175](https://github.com/amberframework/beryl/issues/175) (CRYPTO-32) |
| Signature representative below n | RFC 8017 5.2.2 RSAVP1 step 1 (0 <= s <= n - 1) | `src/beryl/crypto/v1/rivest_shamir_adleman/public_key.cr:173-177` | `spec/beryl/crypto/v1/rivest_shamir_adleman_spec.cr` "returns false, without raising, for a signature of the wrong size, out of range or altered" | s < n; else nil / false | yes (s = 0 and s = n - 1 pass `apply_public_exponent`; s = n and s = n + 1 return nil and fail both PKCS #1 v1.5 and PSS verify) | [#176](https://github.com/amberframework/beryl/issues/176) (CRYPTO-33) |
| PSS salt fits: sLen <= emLen - hLen - 2 | RFC 8017 9.1.1 EMSA-PSS-ENCODE step 3 | `src/beryl/crypto/v1/rivest_shamir_adleman/private_key.cr:196-199`, `src/beryl/crypto/v1/rivest_shamir_adleman/message_encoding.cr:100-105` | `spec/beryl/crypto/v1/rivest_shamir_adleman_spec.cr` "raises SaltTooLongForModulus when the salt does not fit"; "signs with a fresh salt each time, and the public key verifies with the salt size" | 0 to emLen - hLen - 2 (222 bytes for 2,048-bit SHA-256); else `SaltTooLongForModulus` | yes (0 and 222 accepted, -1 and 223 refused with `SaltTooLongForModulus`) | |
| OAEP message fits: mLen <= k - 2hLen - 2 | RFC 8017 7.1.1 RSAES-OAEP-ENCRYPT step 1b | `src/beryl/crypto/v1/rivest_shamir_adleman/public_key.cr:158-167` | `spec/beryl/crypto/v1/rivest_shamir_adleman_spec.cr` "encrypts the longest message that fits and refuses one byte more" | 0 to k - 2hLen - 2 (190 bytes for 2,048-bit SHA-256); else `MessageTooLongForModulus` | yes (0 and 190 accepted and round-trip; 191 refused with exact `MessageTooLongForModulus` message; below 0 unreachable) | [#177](https://github.com/amberframework/beryl/issues/177) (CRYPTO-34) |

## FIPS 203: ML-KEM

`V1::MLKEM768` and `V1::MLKEM1024` on `ModuleLatticeKeyEncapsulation`.

| Feature | RFC section | Source | Specs | Limits | Boundary-tested | Gap issue |
|---|---|---|---|---|---|---|
| Encapsulation key of exactly 384k + 32 bytes | FIPS 203 7.2 ML-KEM.Encaps, input check 1 (type check) | `src/beryl/crypto/v1/module_lattice_key_encapsulation.cr:53`, `src/beryl/crypto/v1/module_lattice_key_encapsulation.cr:106-109` | `spec/beryl/crypto/v1/module_lattice_key_encapsulation_768_spec.cr` and `..._1024_spec.cr` "refuses an encapsulation key of the wrong size or with a coefficient not below q" | 1,184 (768), 1,568 (1024) (`ENCAPSULATION_KEY_SIZE`); else `InvalidEncapsulationKey` | yes (size accepted, size - 1 and size + 1 refused with exact `InvalidEncapsulationKey` message on ML-KEM-768 and ML-KEM-1024) | [#178](https://github.com/amberframework/beryl/issues/178) (CRYPTO-35) |
| Every coefficient of the encapsulation key below q | FIPS 203 7.2 ML-KEM.Encaps, input check 2 (modulus check) | `src/beryl/crypto/v1/module_lattice_key_encapsulation.cr:110-118` | `spec/beryl/crypto/v1/module_lattice_key_encapsulation_768_spec.cr` and `..._1024_spec.cr` "refuses an encapsulation key of the wrong size or with a coefficient not below q"; `spec/beryl/crypto/wycheproof_module_lattice_key_encapsulation_spec.cr` "passes every case of mlkem_{{ size.id }}_encaps_test.json" | coefficient 0 to q - 1 = 3,328; else `InvalidEncapsulationKey` | yes (0 and q - 1 = 3,328 accepted, q = 3,329 and 4,095 refused with exact `InvalidEncapsulationKey` message in both even and odd 12-bit positions on ML-KEM-768 and ML-KEM-1024) | [#179](https://github.com/amberframework/beryl/issues/179) (CRYPTO-36) |
| Decapsulation key of exactly 768k + 96 bytes whose stored hash matches | FIPS 203 7.3 ML-KEM.Decaps, input checks 2 and 3 | `src/beryl/crypto/v1/module_lattice_key_encapsulation.cr:54`, `src/beryl/crypto/v1/module_lattice_key_encapsulation.cr:362-373` | `spec/beryl/crypto/v1/module_lattice_key_encapsulation_768_spec.cr` and `..._1024_spec.cr` "refuses a decapsulation key of the wrong size or whose hash does not match" | 2,400 (768), 3,168 (1024) (`DECAPSULATION_KEY_SIZE`); else `InvalidDecapsulationKey` | yes (size accepted, size - 1, size + 1 and hash mismatch refused with exact `InvalidDecapsulationKey` message on ML-KEM-768 and ML-KEM-1024) | [#180](https://github.com/amberframework/beryl/issues/180) (CRYPTO-37) |
| Ciphertext of exactly 32(du k + dv) bytes; tampered ones give the implicit-rejection secret | FIPS 203 7.3 ML-KEM.Decaps, input check 1 | `src/beryl/crypto/v1/module_lattice_key_encapsulation.cr:55`, `src/beryl/crypto/v1/module_lattice_key_encapsulation.cr:427-430` | `spec/beryl/crypto/v1/module_lattice_key_encapsulation_768_spec.cr` and `..._1024_spec.cr` "refuses a ciphertext of the wrong size and nothing else"; "returns J(z ‖ c) for a ciphertext with one bit flipped" | 1,088 (768), 1,568 (1024) (`CIPHERTEXT_SIZE`); else `CiphertextSizeMismatch` | yes (size - 1 and size + 1 refused with `CiphertextSizeMismatch`, size accepted) | |
| Seeds d and z and the encapsulation message m of 32 bytes | FIPS 203 6.1 ML-KEM.KeyGen_internal, 6.2 ML-KEM.Encaps_internal | `src/beryl/crypto/v1/module_lattice_key_encapsulation.cr:59`, `src/beryl/crypto/v1/module_lattice_key_encapsulation.cr:162-165`, `src/beryl/crypto/v1/module_lattice_key_encapsulation.cr:280-284` | `spec/beryl/crypto/v1/module_lattice_key_encapsulation_768_spec.cr` and `..._1024_spec.cr` "refuses seeds and messages that are not 32 bytes" | 32 bytes each (`SEED_SIZE`); else `KeySizeMismatch` | yes (32 accepted, 31 and 33 refused with exact `KeySizeMismatch` message for d, z and m on ML-KEM-768 and ML-KEM-1024) | [#181](https://github.com/amberframework/beryl/issues/181) (CRYPTO-38) |

## FIPS 204: ML-DSA

`V1::MLDSA44`, `V1::MLDSA65` and `V1::MLDSA87` on `ModuleLatticeDigitalSignature`.

| Feature | RFC section | Source | Specs | Limits | Boundary-tested | Gap issue |
|---|---|---|---|---|---|---|
| Verification key of exactly its parameter set's size | FIPS 204 7.2 pkDecode; 4 Table 2 | `src/beryl/crypto/v1/module_lattice_digital_signature.cr:146-151`, `src/beryl/crypto/v1/module_lattice_digital_signature.cr:600` | `spec/beryl/crypto/v1/module_lattice_digital_signature_spec.cr` "refuses keys of the wrong size, and a private key whose parts disagree"; `spec/beryl/crypto/wycheproof_module_lattice_digital_signature_spec.cr` "decides every case of mldsa_{{ size }}_verify_test.json as the file does" ("public key truncated by one byte", "public key with one trailing zero byte") | 1,312 / 1,952 / 2,592 bytes (`VERIFICATION_KEY_SIZE`); else `InvalidPublicKey` | yes (size - 1 and size + 1 refused, rescued as `InvalidPublicKey`; size accepted) | |
| Signing key of exactly its parameter set's size | FIPS 204 7.2 skDecode; 4 Table 2 | `src/beryl/crypto/v1/module_lattice_digital_signature.cr:248-255`, `src/beryl/crypto/v1/module_lattice_digital_signature.cr:796-799` | `spec/beryl/crypto/v1/module_lattice_digital_signature_spec.cr` "refuses keys of the wrong size, and a private key whose parts disagree" | 2,560 / 4,032 / 4,896 bytes (`SIGNING_KEY_SIZE`); else `InvalidPrivateKey` | yes (size accepted, size - 1 and size + 1 refused with exact `InvalidPrivateKey` message on ML-DSA-44, -65 and -87) | [#182](https://github.com/amberframework/beryl/issues/182) (CRYPTO-39) |
| Signing-key secrets s1 and s2 within -eta..eta | FIPS 204 7.2 skDecode (BitUnpack with a = b = eta) | `src/beryl/crypto/v1/module_lattice_digital_signature.cr:822-831` | `spec/beryl/crypto/v1/module_lattice_digital_signature_spec.cr` "refuses keys of the wrong size, and a private key whose parts disagree" | packed eta - s from 0 to 2 eta (eta = 2 or 4); else `InvalidPrivateKey` | yes (packed 0 and 2 eta accepted by range check and in valid keys; 2 eta + 1 and field top refused with exact range `InvalidPrivateKey` message for both s1 and s2 across ML-DSA-44, -65 and -87) | [#183](https://github.com/amberframework/beryl/issues/183) (CRYPTO-40) |
| Signature of exactly its parameter set's size | FIPS 204 7.2 sigDecode; 4 Table 2 | `src/beryl/crypto/v1/module_lattice_digital_signature.cr:597-601` | `spec/beryl/crypto/v1/module_lattice_digital_signature_spec.cr` "refuses a signature of the wrong size and a context longer than 255 bytes" | 2,420 / 3,309 / 4,627 bytes (`SIGNATURE_SIZE`); else false | yes (size - 1 and size + 1 return false, size verifies) | |
| Context string of at most 255 bytes | FIPS 204 5.2 ML-DSA.Sign step 1, 5.3 ML-DSA.Verify step 1 | `src/beryl/crypto/v1/module_lattice_digital_signature.cr:56`, `src/beryl/crypto/v1/module_lattice_digital_signature.cr:176-178`, `src/beryl/crypto/v1/module_lattice_digital_signature.cr:281-298` | `spec/beryl/crypto/v1/module_lattice_digital_signature_spec.cr` "refuses a signature of the wrong size and a context longer than 255 bytes"; "verifies its own signatures, for 25 keys, with and without a context" | 0 to 255 bytes (`LARGEST_CONTEXT_SIZE`); sign raises `ContextTooLong`, verify returns false | yes (0 and 255 accepted, 256 refused with `ContextTooLong` and false) | |
| At most omega hints, positions strictly increasing, unused bytes zero | FIPS 204 7.1 HintBitUnpack (Algorithm 21) | `src/beryl/crypto/v1/module_lattice_digital_signature.cr:862-883` | `spec/beryl/crypto/wycheproof_module_lattice_digital_signature_spec.cr` "decides every case of mldsa_{{ size }}_verify_test.json as the file does" ("valid signature with maximum (ω) hints", "signature with omega+1 hints (causing a buffer overflow)", "valid signature where one polynomial has zero hints") | omega = 80 / 55 / 75 (`hint_limit`); else false | yes (omega accepted, omega + 1 refused; below 0 unreachable) | |
| Response z within gamma1 - beta | FIPS 204 6.3 ML-DSA.Verify_internal step 13 | `src/beryl/crypto/v1/module_lattice_digital_signature.cr:614-617` | `spec/beryl/crypto/wycheproof_module_lattice_digital_signature_spec.cr` "decides every case of mldsa_{{ size }}_verify_test.json as the file does" ("z_max below the limit", "index 0 is exactly gamma1 - tau*eta") | \|\|z\|\| < gamma1 - beta (`mask_range - beta`); else false | yes (just below the bound verifies, exactly the bound refused) | |
| Seed xi and signing randomness rnd of 32 bytes | FIPS 204 6.1 ML-DSA.KeyGen_internal, 6.2 ML-DSA.Sign_internal | `src/beryl/crypto/v1/module_lattice_digital_signature.cr:49`, `src/beryl/crypto/v1/module_lattice_digital_signature.cr:235-238`, `src/beryl/crypto/v1/module_lattice_digital_signature.cr:305-318` | `spec/beryl/crypto/v1/module_lattice_digital_signature_spec.cr` "keeps the seed of a generated key, and none for a key read from its expanded form"; "signs differently each time (hedged) and the same with the same randomness" | 32 bytes each (`SEED_SIZE`); else `KeySizeMismatch` | yes (32 accepted, 31 and 33 refused with exact `KeySizeMismatch` message for both seed and rnd across ML-DSA-44, -65 and -87) | [#184](https://github.com/amberframework/beryl/issues/184) (CRYPTO-41) |

## RFC 1321 / FIPS 180-4 SHA-1: legacy MD5 and SHA-1 (compatibility)

`Compatibility::MD5` and `Compatibility::SHA1`, for HMAC, PBKDF2, OAEP and reading old formats; never for signatures.

| Feature | RFC section | Source | Specs | Limits | Boundary-tested | Gap issue |
|---|---|---|---|---|---|---|
| Digests with the shared message-length cap | RFC 1321 3.2 (length mod 2^64); FIPS 180-4 5.1.1 (SHA-1 under 2^64 bits) | `src/beryl/crypto/v1/block_hash_function.cr:24`, `src/beryl/crypto/v1/block_hash_function.cr:120-124`, `src/beryl/crypto/compatibility/message_digest_5.cr:42-48`, `src/beryl/crypto/compatibility/secure_hash_algorithm_1.cr:45-51` | `spec/beryl/crypto/hash_function_spec.cr` "refuses a message past 2^61 - 1 bytes with MessageTooLong"; "hashes the empty message and \"abc\""; "refuses an output buffer of the wrong size"; `spec/beryl/crypto/rfc_vectors_spec.cr` "passes the seven cases of appendix A.5" | 0 to 2^61 - 1 bytes (`MAXIMUM_MESSAGE_BYTESIZE`), same 64-byte-block path that the SHA-256 cap spec asserts; digest 16 / 20 bytes | yes (0 and 2^61 - 1 accepted, 2^61 refused with `MessageTooLong` on MD5 and SHA-1; below 0 is unreachable; output buffer edges asserted per hash) | [#187](https://github.com/amberframework/beryl/issues/187) (CRYPTO-44) |

## ITU-T X.690: Distinguished Encoding Rules (DER)

The DER reader every certificate, CRL and key file goes through (`Beryl::Encoding::DER`).

| Feature | RFC section | Source | Specs | Limits | Boundary-tested | Gap issue |
|---|---|---|---|---|---|---|
| Refuses an input larger than the reader's limit before reading it | X.690 (no limit set); Beryl plan §4 untrusted-input bound | `src/beryl/encoding/distinguished_encoding_rules.cr:27-33`, `src/beryl/encoding/distinguished_encoding_rules.cr:190-197` | `spec/certificates/encoding_spec.cr`: "refuses an input larger than its limit" | 65,536 bytes (`DER::Limits#largest_input_bytesize`, default); raises `Encoding::LimitExceeded` | yes (2-byte NULL and 65,536-byte element accepted, empty fails `read_element`, 65,537 refused with exact `Encoding::LimitExceeded` message; custom 99/100 also asserted) | [#188](https://github.com/amberframework/beryl/issues/188) (CERT-1) |
| Refuses elements nested deeper than the limit | X.690 (no limit set); Beryl plan §4 | `src/beryl/encoding/distinguished_encoding_rules.cr:27-33`, `src/beryl/encoding/distinguished_encoding_rules.cr:200-209` | `spec/certificates/encoding_spec.cr`: "refuses nesting deeper than its limit" | 32 levels (`DER::Limits#largest_nesting_depth`); raises `Encoding::LimitExceeded` "elements nest deeper than 32 levels" | yes (0 levels and 32 nested SEQUENCEs read to leaf, 33 refused with exact `Encoding::LimitExceeded` message) | [#189](https://github.com/amberframework/beryl/issues/189) (CERT-2) |
| Definite lengths only, in their shortest form | X.690 8.1.3, 10.1 (DER definite, minimal length) | `src/beryl/encoding/distinguished_encoding_rules.cr:449-465` | `spec/certificates/encoding_spec.cr`: "refuses #{description}" (an indefinite length), "refuses #{description}" (a long-form length under 128), "refuses #{description}" (a length with a leading zero), "refuses #{description}" (a length past the input) | short form 0..127; long form 128 and up with 1 to 4 length bytes (literal `4`), no leading zero byte; no indefinite form (0x80); at most `Int32::MAX` | partial: indefinite, leading zero, long form of 1 and overrun refused; 4 length bytes accepted / 5 refused not asserted; long form 128 accepted / 127 refused asserted only on the refused side (value 1, not 127) | [CERT-3](#cert-3) in [#190](https://github.com/amberframework/beryl/issues/190), [CERT-4](#cert-4) in [#190](https://github.com/amberframework/beryl/issues/190) |
| Tag numbers: low form below 31, high-tag form of at most 4 base-128 groups with no leading zero group | X.690 8.1.2.4 | `src/beryl/encoding/distinguished_encoding_rules.cr:426-447` | `spec/certificates/encoding_spec.cr`: "refuses #{description}" (a tag number below 31 in the long form) | high-tag form numbers 31 and up; at most 4 groups (literal `4`); first group never 0x80 | partial: 5 in the long form refused; 30 / 31 and 4 / 5 groups not asserted | [CERT-5](#cert-5) in [#190](https://github.com/amberframework/beryl/issues/190) |
| INTEGER in its shortest form, and small integers of at most 8 bytes | X.690 8.3.2 | `src/beryl/encoding/distinguished_encoding_rules.cr:480-488`, `src/beryl/encoding/distinguished_encoding_rules.cr:383-391` | `spec/certificates/encoding_spec.cr`: "refuses #{description}" (a non-minimal integer), "refuses a certificate whose explicit version is #{description}" (an INTEGER longer than 8 bytes), "refuses a certificate whose explicit version is #{description}" (a version of 64 bits) | at least 1 content byte; at most 8 bytes for `read_small_integer` | partial: 8 bytes read and 9 refused with the exact message; an INTEGER with no contents ("an INTEGER has no contents") is not asserted | [CERT-6](#cert-6) in [#190](https://github.com/amberframework/beryl/issues/190) |
| BOOLEAN is one byte, 0x00 or 0xFF | X.690 11.1 | `src/beryl/encoding/distinguished_encoding_rules.cr:321`, `src/beryl/encoding/distinguished_encoding_rules.cr:346-356` | `spec/certificates/encoding_spec.cr`: "refuses #{description}" (a BOOLEAN that is neither 0 nor FF), "reads a sequence of an integer, a boolean and an object identifier" | exactly 1 content byte | partial: value rule asserted; 0 and 2 content bytes ("a BOOLEAN has one content byte") not asserted | [CERT-7](#cert-7) in [#190](https://github.com/amberframework/beryl/issues/190) |
| OBJECT IDENTIFIER arcs: no leading zero group, last byte ends an arc, at most 9 groups per arc | X.690 8.19.2 | `src/beryl/encoding/distinguished_encoding_rules.cr:491-507` | `spec/certificates/encoding_spec.cr`: "refuses #{description}" (an OID arc with a leading zero group) | at least 1 content byte; at most 9 base-128 groups (63 bits) per arc | partial: leading zero group refused; 9 / 10 groups, empty contents and an unterminated arc not asserted | [CERT-8](#cert-8) in [#190](https://github.com/amberframework/beryl/issues/190) |
| BIT STRING: 0 to 7 unused bits, unused bits zero, none on an empty string | X.690 8.6.2, 11.2 | `src/beryl/encoding/distinguished_encoding_rules.cr:511-525` | `spec/certificates/encoding_spec.cr`: "refuses #{description}" (a BIT STRING with unused bits set) | unused-bit count 0..7 | partial: unused bits set refused; 7 accepted / 8 refused not asserted | [CERT-9](#cert-9) in [#190](https://github.com/amberframework/beryl/issues/190) |
| UTCTime and GeneralizedTime in their DER form, UTC, whole seconds | X.690 11.7, 11.8; RFC 5280 4.1.2.5.1, 4.1.2.5.2 | `src/beryl/encoding/distinguished_encoding_rules.cr:528-563` | `spec/certificates/encoding_spec.cr`: "reads both time forms and refuses others" | UTCTime 13 characters ending `Z`, years 50..99 are 19YY and 00..49 are 20YY; GeneralizedTime 15 characters ending `Z`; month 1..12, day 1..days in month, hour 0..23, minute 0..59, second 0..59 | partial: 491231235959Z (2049) and 20500101000000Z read, an 11-character UTCTime and February 30 refused; the 49 / 50 pivot and the hour, minute, second and month edges are not asserted | [CERT-10](#cert-10) in [#190](https://github.com/amberframework/beryl/issues/190), [CERT-11](#cert-11) in [#190](https://github.com/amberframework/beryl/issues/190) |

## RFC 7468: Textual encodings (PEM)

The PEM reader for certificates, CRLs and key files (`Beryl::Encoding::PEM`).

| Feature | RFC section | Source | Specs | Limits | Boundary-tested | Gap issue |
|---|---|---|---|---|---|---|
| Refuses PEM text over the size limit | RFC 7468 (no limit set) | `src/beryl/encoding/privacy_enhanced_mail.cr:22-32` | `spec/certificates/module_lattice_signature_certificate_spec.cr`: reads RFC 9881 text with `largest_text_bytesize` equal to its own size (helper at line 19) | 4 MiB (`PEM::LARGEST_TEXT_BYTESIZE`, `largest_text_bytesize:`); raises `Encoding::LimitExceeded` | partial: text at exactly a custom limit accepted; one byte over not asserted | [CERT-12](#cert-12) in [#190](https://github.com/amberframework/beryl/issues/190) |
| Encapsulation boundaries and labels | RFC 7468 2, 3 | `src/beryl/encoding/privacy_enhanced_mail.cr:34-57`, `src/beryl/encoding/privacy_enhanced_mail.cr:78-89` | `spec/certificates/encoding_spec.cr`: "reads blocks and ignores text around them", "refuses a block whose END label differs, or that never ends" | label characters A-Z, a-z, 0-9, space, `-`, `#` (stricter than RFC 7468's printable ASCII); BEGIN and END labels equal | no: no spec asserts the allowed label characters or one outside them | [CERT-13](#cert-13) in [#190](https://github.com/amberframework/beryl/issues/190) |
| Base64 body: base64 alphabet, padded to whole groups, canonical | RFC 7468 3 (strict parser) | `src/beryl/encoding/privacy_enhanced_mail.cr:91-107` | `spec/certificates/encoding_spec.cr`: "refuses a block whose END label differs, or that never ends" (a `*` in the body) | length a multiple of 4; at most 2 `=` and only at the end; padding bits zero | partial: a character outside the alphabet refused; padding and canonical-form rules not asserted | [CERT-14](#cert-14) in [#190](https://github.com/amberframework/beryl/issues/190) |

## RFC 5280: X.509 certificates, CRLs and path validation

Certificate and CRL parsing and the path validation `ChainVerification` runs (WebPKI profile; x509-limbo cases assert the verdict only, never the reason).

| Feature | RFC section | Source | Specs | Limits | Boundary-tested | Gap issue |
|---|---|---|---|---|---|---|
| Certificate structure and version | RFC 5280 4.1, 4.1.2.1 Version | `src/beryl/certificates/certificate.cr:88-163` (version at 109-121) | `spec/certificates/encoding_spec.cr`: "refuses a certificate whose explicit version is #{description}" (v1 written out), (a version past v3), (a negative version), (a version over 32 bits); "verifies a real chain against the Mozilla roots" | explicit version value 1..2 (v2, v3); v1 only by omission; path validation accepts version 3 only (`common_profile_violation`, `src/beryl/certificates/chain_verification.cr:195-228`) | partial: 0 (explicit v1) and 3 refused with exact messages, v3 read from real certificates; v2 (value 1) as the smallest explicit version not asserted | [CERT-15](#cert-15) in [#190](https://github.com/amberframework/beryl/issues/190) |
| Signature algorithm equal inside and outside the signed part | RFC 5280 4.1.1.2 | `src/beryl/certificates/certificate.cr:157-159` | none | equality rule, no numeric limit | no | [CERT-42](#cert-42) in [#190](https://github.com/amberframework/beryl/issues/190) |
| Serial number positive, non-zero, at most 20 octets | RFC 5280 4.1.2.2 Serial Number | `src/beryl/certificates/chain_verification.cr:232-240` | `spec/certificates/x509_limbo_spec.cr`: "decides every applicable case as expected" (`rfc5280::serial::too-long`, `::zero`, `::negative`, verdict only) | 1 to 20 octets of magnitude (literal `20`); not applied to trust anchors | partial: too long, zero and negative refused by verdict only; 20 octets accepted and 21 refused with the reason are not asserted | [CERT-16](#cert-16) in [#190](https://github.com/amberframework/beryl/issues/190) |
| Validity window, both ends inclusive, at whole seconds | RFC 5280 4.1.2.5 Validity, 6.1.3(a)(2) | `src/beryl/certificates/certificate.cr:252-256`, `src/beryl/certificates/chain_verification.cr:148-150`, `src/beryl/certificates/chain_verification.cr:485-491` | `spec/certificates/x509_limbo_spec.cr` (`rfc5280::validity::notbefore-exact`, `::notafter-exact`, `::expired-1-second`, `::not-yet-valid-1-second`, verdict only); `spec/beryl/tls/handshake_spec.cr`: "refuses an expired certificate (certificate_expired)" | notBefore <= time <= notAfter | partial: all four edges asserted by verdict only; the `LeafExpiredOrNotYetValid` reason is not asserted at the edges | [CERT-17](#cert-17) in [#190](https://github.com/amberframework/beryl/issues/190) |
| Unique identifiers and extensions by version; non-empty, non-repeated extension list | RFC 5280 4.1.2.8, 4.1.2.9, 4.2 | `src/beryl/certificates/certificate.cr:130-145`, `src/beryl/certificates/certificate.cr:183-189` | none | extensions list holds at least 1 extension; each extension at most once | no | [CERT-18](#cert-18) in [#190](https://github.com/amberframework/beryl/issues/190), [CERT-19](#cert-19) in [#190](https://github.com/amberframework/beryl/issues/190) |
| Critical extensions Beryl does not understand are refused | RFC 5280 4.2, 4.2.1.11, 6.1 | `src/beryl/certificates/certificate.cr:57-73`, `src/beryl/certificates/certificate.cr:231-233`, `src/beryl/certificates/chain_verification.cr:197-230` | `spec/certificates/policy_constraints_spec.cr`: "verifies the chain without the extension, the critical extensions Beryl processes included", "refuses a chain whose intermediate carries a critical policyConstraints, as an unknown critical extension", "still refuses a non-critical policyConstraints, which RFC 5280 requires critical", "refuses a leaf that carries a critical policyConstraints, as an unknown critical extension", "refuses a trust anchor that carries a critical policyConstraints, as an unknown critical extension"; "an extension Beryl does not know": "is accepted on the leaf and an intermediate when not critical", "refuses the leaf when critical", "refuses an intermediate when critical"; `spec/certificates/x509_limbo_spec.cr` (verdict only) | `Certificate::LIST_OF_UNDERSTOOD_EXTENSIONS` (9 extensions; policyConstraints is not one, since Beryl does not run RFC 5280 6.1 policy processing, so a certificate with policyConstraints is refused whether or not it is critical) | yes: an unknown extension non-critical on the leaf and an intermediate verifies, and critical on either is refused with "an unknown critical extension"; a critical policyConstraints on the leaf, an intermediate or the anchor is refused with that reason; critical basicConstraints, keyUsage, certificatePolicies and nameConstraints on an intermediate verify | [CERT-43](#cert-43) in [#190](https://github.com/amberframework/beryl/issues/190) |
| basicConstraints and pathLenConstraint | RFC 5280 4.2.1.9, 6.1.4(k), (l), (m) | `src/beryl/certificates/extensions.cr:51-62`, `src/beryl/certificates/chain_verification.cr:244-266`, `src/beryl/certificates/chain_verification.cr:511-519` | `spec/certificates/x509_limbo_spec.cr` (`pathlen::ee-with-intermediate-pathlen-0`, `::intermediate-violates-pathlen-0`, `::self-issued-certs-pathlen` and others, verdict only) | pathLenConstraint 0 and up (negative refused, "a negative path length constraint"); non-self-issued intermediates below an issuer <= its pathLenConstraint; issuers need cA and a critical basicConstraints | partial: pathLen 0 with 0 intermediates accepted and with 1 refused by verdict only; a negative pathLen and the exact reason are not asserted | [CERT-20](#cert-20) in [#190](https://github.com/amberframework/beryl/issues/190) |
| keyUsage | RFC 5280 4.2.1.3 | `src/beryl/certificates/extensions.cr:64-73`, `src/beryl/certificates/chain_verification.cr:252-253`, `src/beryl/certificates/chain_verification.cr:310-316` | `spec/certificates/encoding_spec.cr`: "refuses a key usage with no bit set (RFC 5280 §4.2.1.3)"; `spec/beryl/tls/handshake_spec.cr`: "refuses a leaf whose key usage leaves out digitalSignature, even without verification (bad_certificate)" | at least 1 bit set; at most 16 bits in the BIT STRING (literal `16`, while the message says "more than 9 bits"; RFC 5280 defines bits 0..8, and bits 9..15 are read and ignored) | partial: 0 bits refused; 9 bits accepted, 16 accepted and 17 refused not asserted | [CERT-21](#cert-21) in [#190](https://github.com/amberframework/beryl/issues/190) |
| extendedKeyUsage non-empty and matching the purpose | RFC 5280 4.2.1.12 | `src/beryl/certificates/extensions.cr:75-83`, `src/beryl/certificates/chain_verification.cr:218-219`, `src/beryl/certificates/chain_verification.cr:383-392` | `spec/beryl/tls/client_certificate_spec.cr`: "refuses a leaf whose extended key usage is serverAuth only (bad_certificate)"; `spec/certificates/x509_limbo_spec.cr` (verdict only) | at least 1 purpose | partial: purpose mismatch asserted; an empty extension ("an extended key usage extension with no purpose") and 1 purpose accepted not asserted | [CERT-22](#cert-22) in [#190](https://github.com/amberframework/beryl/issues/190) |
| subjectAltName non-empty, criticality by subject | RFC 5280 4.2.1.6 | `src/beryl/certificates/extensions.cr:106-108`, `src/beryl/certificates/chain_verification.cr:221-222`, `src/beryl/certificates/chain_verification.cr:321-333` | `spec/certificates/x509_limbo_spec.cr` (`rfc5280::san::*`, `webpki::san::*`, verdict only); `spec/certificates/encoding_spec.cr`: "matches DNS names as RFC 9525 §6.3 says" | at least 1 name; critical exactly when the subject is empty | partial: an empty SAN ("a subject alternative name extension with no name") not asserted | [CERT-23](#cert-23) in [#190](https://github.com/amberframework/beryl/issues/190) |
| Name constraints: well-formed, applied to every name below the issuer | RFC 5280 4.2.1.10, 6.1.4(g) | `src/beryl/certificates/name_constraint_check.cr:43-80`, `src/beryl/certificates/name_constraint_check.cr:111-138`, `src/beryl/certificates/chain_verification.cr:521-536` | `spec/certificates/x509_limbo_spec.cr` (`rfc5280::nc::*`, `webpki::nc::*`, verdict only) | iPAddress constraint of 8 bytes (IPv4) or 32 bytes (IPv6) with a contiguous mask; no name constraints on a leaf | no: the 8 / 32-byte rule is not asserted at 7, 9, 31 or 33 bytes | [CERT-24](#cert-24) in [#190](https://github.com/amberframework/beryl/issues/190) |
| Name constraint comparison budget | RFC 5280 6.1.4(g) (no limit set); Beryl plan §4 | `src/beryl/certificates/chain_verification.cr:91`, `src/beryl/certificates/chain_verification.cr:100`, `src/beryl/certificates/name_constraint_check.cr:38-39`, `src/beryl/certificates/name_constraint_check.cr:182-185` | none | 250,000 comparisons per verification (`ChainVerification::Limits#largest_name_constraint_comparison_count`); raises `VerificationFailed` with `BudgetExceeded` | no | [CERT-25](#cert-25) in [#190](https://github.com/amberframework/beryl/issues/190) |
| Path building depth | RFC 5280 6.1 (no limit set); Beryl plan §4 | `src/beryl/certificates/chain_verification.cr:81`, `src/beryl/certificates/chain_verification.cr:95`, `src/beryl/certificates/chain_verification.cr:439` | none | 8 intermediates on one path (`ChainVerification::Limits#largest_path_depth`); a deeper path is not tried, ending in `NoTrustedPath` | no | [CERT-26](#cert-26) in [#190](https://github.com/amberframework/beryl/issues/190) |
| Signature checks while building paths | RFC 5280 6.1 (no limit set); Beryl plan §4 | `src/beryl/certificates/chain_verification.cr:83`, `src/beryl/certificates/chain_verification.cr:96`, `src/beryl/certificates/chain_verification.cr:493-509` | `spec/certificates/issuer_name_fallback_spec.cr`: "keeps the signature-count limit when many same-named intermediates offer no key identifier to sort by", "still tries the candidate whose subject key identifier matches first when the leaf has one" | 100 signature checks (`ChainVerification::Limits#largest_signature_check_count`); raises `VerificationFailed` with `BudgetExceeded` | partial: refusal with 7 candidates under a limit of 3 and success within 3; exactly N accepted and N + 1 refused not asserted | [CERT-27](#cert-27) in [#190](https://github.com/amberframework/beryl/issues/190) |
| Elapsed-time budget for one verification | RFC 5280 6.1 (no limit set); Beryl plan §4 | `src/beryl/certificates/chain_verification.cr:85`, `src/beryl/certificates/chain_verification.cr:97`, `src/beryl/certificates/chain_verification.cr:467-470` | none (x509-limbo widens it to 5 seconds in debug builds) | 50 ms (`ChainVerification::Limits#largest_elapsed_time`); raises `VerificationFailed` with `BudgetExceeded` | no | [CERT-28](#cert-28) in [#190](https://github.com/amberframework/beryl/issues/190) |
| Certificates presented, count | RFC 5280 6.1 (no limit set); Beryl plan §4 | `src/beryl/certificates/chain_verification.cr:87`, `src/beryl/certificates/chain_verification.cr:98`, `src/beryl/certificates/chain_verification.cr:135-140` | none | 64 certificates, leaf included (`ChainVerification::Limits#largest_presented_certificate_count`); raises `VerificationFailed` with `TooManyCertificates` | no | [CERT-29](#cert-29) in [#190](https://github.com/amberframework/beryl/issues/190) |
| Certificates presented, bytes | RFC 5280 6.1 (no limit set); Beryl plan §4 | `src/beryl/certificates/chain_verification.cr:89`, `src/beryl/certificates/chain_verification.cr:99`, `src/beryl/certificates/chain_verification.cr:135-140` | none | 65,536 bytes of DER, leaf included (`ChainVerification::Limits#largest_presented_bytesize`); raises `VerificationFailed` with `TooManyCertificates` | no | [CERT-30](#cert-30) in [#190](https://github.com/amberframework/beryl/issues/190) |
| Caller's bound on intermediates | RFC 5280 6.1.1 (max_path_length input) | `src/beryl/certificates/chain_verification.cr:124-134`, `src/beryl/certificates/chain_verification.cr:520-523` | `spec/certificates/x509_limbo_spec.cr` (`pathlen::max-chain-depth-0`, `::max-chain-depth-0-exhausted`, `::max-chain-depth-1`, `::max-chain-depth-1-exhausted`, `::max-chain-depth-1-self-issued`, verdict only) | `largest_intermediate_count:` argument; self-issued intermediates not counted | partial: N accepted and N + 1 refused by verdict only, at N = 0 and 1; the reason is not asserted | [CERT-31](#cert-31) in [#190](https://github.com/amberframework/beryl/issues/190) |
| Issuer profile: cA, critical basicConstraints, keyCertSign, subject key identifier on intermediates | RFC 5280 4.2.1.2, 4.2.1.3, 4.2.1.9, 6.1.4(k), (n) | `src/beryl/certificates/chain_verification.cr:244-302` | `spec/certificates/x509_limbo_spec.cr` (verdict only); `spec/certificates/issuer_name_fallback_spec.cr` | rules, no numeric limit | partial: x509-limbo verdicts only, never the reason | [CERT-44](#cert-44) in [#190](https://github.com/amberframework/beryl/issues/190) |
| SHA-1 and MD5 certificate signatures refused | RFC 9155, RFC 6151 (with RFC 5280 4.1.1.2) | `src/beryl/certificates/chain_verification.cr:184-192` | `spec/certificates/sha1_signature_refusal_spec.cr`: "refuses a leaf signed with sha1WithRSAEncryption, naming SHA-1", "refuses an intermediate signed with ecdsa-with-SHA1, naming SHA-1" | algorithm set, no numeric limit | yes: SHA-1 leaf and intermediate refused naming SHA-1; every SHA-1 and MD5 algorithm identifier named; SHA-256 chains accepted |  |
| CRL reading | RFC 5280 5.1, 5.1.2.1 | `src/beryl/certificates/certificate_revocation_list.cr:26`, `src/beryl/certificates/certificate_revocation_list.cr:39-129` | `spec/certificates/x509_limbo_spec.cr` (`crl::structure::*`, verdict only) | 16 MiB per CRL (`CertificateRevocationList::DEFAULT_LIMITS`, `largest_input_bytesize`); version v2 only | no: the 16 MiB edge is not asserted | [CERT-32](#cert-32) in [#190](https://github.com/amberframework/beryl/issues/190) |
| CRL use: signature, cRLSign, thisUpdate and nextUpdate, CRL number, critical extensions, duplicate serials | RFC 5280 5.1.2.4, 5.1.2.5, 5.2.3, 6.3.3 | `src/beryl/certificates/certificate_revocation_list.cr:139-169`, `src/beryl/certificates/chain_verification.cr:538-553` | `spec/certificates/x509_limbo_spec.cr` (`crl::temporal::this-update-in-future`, `::next-update-in-past`, `crl::crlnumber-missing`, `crl::issuer-missing-crlsign` and others, verdict only) | thisUpdate <= time <= nextUpdate (whole seconds) | partial: a future thisUpdate and a past nextUpdate refused by verdict only; the exact-second edges and the reasons are not asserted | [CERT-33](#cert-33) in [#190](https://github.com/amberframework/beryl/issues/190) |

## RFC 9525 (obsoletes RFC 6125): Service identity

The reference identity a TLS client checks the leaf against, and the CA/Browser Forum wildcard rule over the Public Suffix List.

| Feature | RFC section | Source | Specs | Limits | Boundary-tested | Gap issue |
|---|---|---|---|---|---|---|
| Reference DNS name: LDH labels in A-label form | RFC 9525 6.1; RFC 1123 2.1; RFC 1035 2.3.4 | `src/beryl/certificates/service_identity.cr:35-47`, `src/beryl/certificates/service_identity.cr:101-121` | `spec/certificates/encoding_spec.cr`: "refuses a reference that is neither a name nor an address", "accepts 1-byte and 253-byte names and refuses empty and 254-byte names", "accepts 1-byte and 63-byte labels and refuses 64-byte, empty, leading-hyphen, and trailing-hyphen labels" | name 1 to 253 bytes (literal `253`); label 1 to 63 bytes (literal `63`); letters, digits, `-` (and `_` in a reference only); no leading or trailing hyphen; not all-numeric; one trailing dot dropped | yes: 1/253/254-byte names, 1/63/64-byte labels, empty name/label, and leading/trailing hyphen asserted |  |
| DNS-ID matching and wildcards | RFC 9525 6.3, 7.2; CA/Browser Forum BR 3.2.2.6 | `src/beryl/certificates/service_identity.cr:72-95`, `src/beryl/certificates/public_suffix_list.cr:62-71` | `spec/certificates/encoding_spec.cr`: "matches DNS names as RFC 9525 §6.3 says"; `spec/certificates/wildcard_public_suffix_spec.cr`: "keeps the wildcard to the whole left-most label, matching one label", "refuses a wildcard over an ICANN-section suffix", "refuses a wildcard over a multi-label ICANN suffix with a name mismatch", "accepts a wildcard directly under a PRIVATE-section suffix", "accepts a wildcard over a registrable name whose parent is an ICANN suffix", "matches a public suffix named exactly, with no wildcard", "reads only the ICANN section of the list" | wildcard is the whole left-most label and matches exactly 1 label; base at least 2 labels, not an ICANN-section public suffix; case-insensitive; one trailing dot dropped | yes: one label matched, zero and two labels refused; `*.example.com` allowed and `*.com`, `*.co.uk` refused | none |
| IP-ID: reference IP addresses and their match | RFC 9525 6.4, 7.1; RFC 4291 2.2; RFC 5952 4 | `src/beryl/certificates/service_identity.cr:126-203`, `src/beryl/certificates/service_identity.cr:205-232` | `spec/certificates/encoding_spec.cr`: "reads IP addresses and writes them in canonical form", "accepts 0.0.0.0 and 255.255.255.255 and refuses -1, 256, empty octets, wrong part counts, 4-digit octets, and leading zeros", "accepts :: (2 chars) and the 45-char embedded-IPv4 form, and refuses 1-char, empty-group, 46-char, 5-hex-digit, and double :: forms"; `spec/beryl/tls/handshake_spec.cr`: "accepts the server's IP address when the client connects by address" | IPv4: 4 decimal parts, each 1 to 3 digits, no leading zero, 0 to 255; IPv6 text at most 45 characters (literal `45`), groups of 1 to 4 hex digits, at most one `::` | yes: -1/0/255/256 and empty IPv4 octets, 1/2/45/46-char IPv6, empty hex groups, 5-hex-digit group and double `::` asserted |  |
| Verification failures to TLS alerts | RFC 8446 6.2 (RFC 9846 6.2) | `src/beryl/tls/certificate_verifier.cr:37-44`, `src/beryl/tls/certificate_verifier.cr:122-138` | `spec/beryl/tls/handshake_spec.cr`: "refuses a certificate for another name (bad_certificate)", "refuses a chain to a root the client does not trust (unknown_ca)", "refuses an expired certificate (certificate_expired)", "maps every FailureReason to its RFC 8446 §6.2 alert description", "completes a handshake with a CRL revoking another serial and ends with certificate_revoked when the leaf serial is listed" | mapping, no numeric limit | yes: Revoked to `certificate_revoked` asserted in handshake and every `FailureReason` mapped |  |

## RFC 5208 / RFC 5958, RFC 5915, RFC 8410, RFC 8017: Private key files

`PrivateKeyFile` reads the PKCS #8, SEC 1 and PKCS #1 keys a TLS context loads.

| Feature | RFC section | Source | Specs | Limits | Boundary-tested | Gap issue |
|---|---|---|---|---|---|---|
| PKCS #8 PrivateKeyInfo / OneAsymmetricKey | RFC 5208 5; RFC 5958 2 | `src/beryl/certificates/private_key_file.cr:48-92` | `spec/certificates/encoding_spec.cr`: "reads a P-256 key from SEC 1 and from PKCS #8", "reads an Ed25519 key from PKCS #8 (RFC 8410 §7)", "accepts version 0 and version 1 (with public key [1]) and refuses version -1 and version 2" | version 0 or 1; raises `UnsupportedKey` "PKCS #8 version N" otherwise | yes: versions 0 and 1 accepted; -1 and 2 refused with exact `UnsupportedKey` |  |
| SEC 1 ECPrivateKey | RFC 5915 3 | `src/beryl/certificates/private_key_file.cr:128-151` | `spec/certificates/encoding_spec.cr`: "reads a P-256 key from SEC 1 and from PKCS #8", "refuses a key on a curve Beryl does not sign with", "accepts version 1 and refuses version 0 and version 2" | version 1 only; named curve P-256 only; curves in PKCS #8 and ECPrivateKey agree | yes: version 1 accepted; versions 0 and 2 refused with exact `UnsupportedKey` |  |
| Ed25519 private key in PKCS #8 | RFC 8410 7 | `src/beryl/certificates/private_key_file.cr:68-72` | `spec/certificates/encoding_spec.cr`: "reads an Ed25519 key from PKCS #8 (RFC 8410 §7)", "accepts a 32-byte seed without parameters and refuses 31-byte, 33-byte, and parameterized keys" | seed exactly 32 bytes (`Crypto::V1::Ed25519::SEED_BYTESIZE`); no algorithm parameters | yes: 32 accepted; 31, 33, and parameters present refused with exact `UnsupportedKey` |  |
| RSA PKCS #1 RSAPrivateKey | RFC 8017 A.1.2 | `src/beryl/certificates/private_key_file.cr:154-176` | `spec/certificates/encoding_spec.cr`: "reads an RSA key from PKCS #1", "accepts version 0, refuses version -1 and version 1 (UnsupportedKey), and refuses trailing bytes (MalformedCertificate)" | version 0 (two-prime) only; raises `UnsupportedKey` "an RSA key with more than two primes" | yes: version 0 accepted; versions -1 and 1 (`UnsupportedKey`) and trailing bytes (`MalformedCertificate`) refused |  |

## Boundary gaps tracked in one issue

These gaps have no issue of their own; [#190](https://github.com/amberframework/beryl/issues/190) tracks them together. Each entry is complete enough to write its spec from: the limit, the source, the standard's value, the code's value and the boundary table the spec should assert (smallest valid, largest valid, one step outside each, with the exact error). When a spec lands, change its row's verdict and delete its entry here.

### CERT-3

**DER long-form length of at most 4 length bytes (X.690 8.1.3.5)**

- Feature and source: `read_length`. `src/beryl/encoding/distinguished_encoding_rules.cr:449-465`.
- Standard: X.690 8.1.3.5 allows 1 to 126 length bytes; DER (10.1) requires the shortest form.
- Code today: at most 4 length bytes (literal `4` at line 455), and the value at most `Int32::MAX`.
- Spec goes in: spec/certificates/encoding_spec.cr

smallest valid 1 length byte (`0x81 0x80` with 128 content bytes) reads; largest valid 4 length bytes (`0x84 0x00 ...` is a leading zero, so use `0x84 0x01 0x00 0x00 0x00` against an input that is short: expect "the length 16777216 runs past the N bytes left", proving the header was accepted); one step above 5 length bytes (`0x85 ...`) raises MalformedEncoding "a length of 5 bytes"; below n/a (0x80 is the indefinite form, already asserted).

### CERT-4

**DER long-form length of at least 128 (X.690 10.1)**

- Feature and source: `read_length` refuses a long form for a value the short form holds. Same source.
- Standard: X.690 10.1, shortest form.
- Code today: long form value at least `0x80`.
- Spec goes in: spec/certificates/encoding_spec.cr

short form 127 (`0x04 0x7f` + 127 bytes) reads; long form 128 (`0x04 0x81 0x80` + 128 bytes) reads; long form 127 (`0x04 0x81 0x7f` + 127 bytes) raises MalformedEncoding "a length under 128 in the long form"; short form 128 is not expressible (0x80 is indefinite: "an indefinite length (BER, not DER)").

### CERT-5

**DER high-tag-number form, 31 and up in at most 4 groups (X.690 8.1.2.4)**

- Feature and source: `read_tag`. `src/beryl/encoding/distinguished_encoding_rules.cr:426-447`.
- Standard: X.690 8.1.2.4: high-tag form only for numbers 31 and up, first group not 0x80.
- Code today: at least 31; at most 4 base-128 groups (literal `4`).
- Spec goes in: spec/certificates/encoding_spec.cr

smallest valid 31 (`0x9f 0x1f 0x00`, context class) reads; one below 30 (`0x9f 0x1e 0x00`) raises "a tag number below 31 in the long form"; largest valid 4 groups (`0x9f 0xff 0xff 0xff 0x7f 0x00`) reads; 5 groups (`0x9f 0x81 0x80 0x80 0x80 0x00 0x00`) raises "a tag number longer than 4 groups".

### CERT-6

**DER INTEGER of at least one content byte (X.690 8.3.1)**

- Feature and source: `check_minimal_integer`, `read_small_integer`. `src/beryl/encoding/distinguished_encoding_rules.cr:480-488`, `:383-391`.
- Standard: X.690 8.3.1: one or more octets.
- Code today: refuses empty contents; `read_small_integer` at most 8 bytes (8 and 9 already asserted).
- Spec goes in: spec/certificates/encoding_spec.cr

smallest valid 1 byte (`0x02 0x01 0x00`) reads 0; one below 0 bytes (`0x02 0x00`) raises MalformedEncoding "an INTEGER has no contents"; largest valid 8 bytes reads (asserted); 9 bytes "the INTEGER does not fit in 64 bits" (asserted).

### CERT-7

**DER BOOLEAN of exactly one content byte (X.690 8.2.1)**

- Feature and source: `read_boolean`, `check_universal_contents`. `src/beryl/encoding/distinguished_encoding_rules.cr:346-356`, `:321`.
- Standard: X.690 8.2.1: a single octet; 11.1: 0x00 or 0xFF.
- Code today: exactly 1.
- Spec goes in: spec/certificates/encoding_spec.cr

valid 1 byte (`0x01 0x01 0xff`) reads true; 0 bytes (`0x01 0x00`) raises "a BOOLEAN has one content byte"; 2 bytes (`0x01 0x02 0xff 0xff`) raises "a BOOLEAN has one content byte".

### CERT-8

**OBJECT IDENTIFIER arc of at most 9 base-128 groups (X.690 8.19.2)**

- Feature and source: `check_object_identifier`. `src/beryl/encoding/distinguished_encoding_rules.cr:491-507`.
- Standard: X.690 8.19.2 sets no arc bound; Beryl caps an arc at 63 bits.
- Code today: 9 groups per arc (literal `9`), at least 1 content byte, last byte ends an arc.
- Spec goes in: spec/certificates/encoding_spec.cr

smallest valid 1 byte (`0x06 0x01 0x2a`) passes; 0 bytes (`0x06 0x00`) raises "an OBJECT IDENTIFIER has no contents"; an arc of 9 groups (`0x2a` then `0xff x8, 0x7f`) passes; 10 groups raises "an OBJECT IDENTIFIER arc longer than 63 bits"; a final byte with the high bit set (`0x06 0x02 0x2a 0x81`) raises "an OBJECT IDENTIFIER ends inside an arc".

### CERT-9

**BIT STRING unused-bit count of 0 to 7 (X.690 8.6.2.2)**

- Feature and source: `decode_bit_string`. `src/beryl/encoding/distinguished_encoding_rules.cr:511-525`.
- Standard: X.690 8.6.2.2: 0 to 7; 8.6.2.3: 0 when empty; 11.2.1: unused bits zero.
- Code today: same.
- Spec goes in: spec/certificates/encoding_spec.cr

0 (`0x03 0x02 0x00 0xff`) reads; 7 (`0x03 0x02 0x07 0x80`) reads; 8 (`0x03 0x02 0x08 0x00`) raises "a BIT STRING with more than 7 unused bits"; empty with 0 (`0x03 0x01 0x00`) reads; empty with 1 (`0x03 0x01 0x01`) raises "an empty BIT STRING with unused bits"; no contents (`0x03 0x00`) raises "a BIT STRING has no contents".

### CERT-10

**UTCTime two-digit year pivot at 50 (RFC 5280 4.1.2.5.1)**

- Feature and source: `decode_time`. `src/beryl/encoding/distinguished_encoding_rules.cr:528-553`.
- Standard: RFC 5280 4.1.2.5.1: YY 50 and up is 19YY, below 50 is 20YY.
- Code today: same (line 533).
- Spec goes in: spec/certificates/encoding_spec.cr

`000101000000Z` reads 2000-01-01; `491231235959Z` reads 2049 (asserted); `500101000000Z` reads 1950-01-01; `991231235959Z` reads 1999-12-31.

### CERT-11

**certificate time field ranges and lengths (RFC 5280 4.1.2.5)**

- Feature and source: `decode_time`, `decimal`. `src/beryl/encoding/distinguished_encoding_rules.cr:528-563`.
- Standard: RFC 5280 4.1.2.5.1/4.1.2.5.2: YYMMDDHHMMSSZ and YYYYMMDDHHMMSSZ, seconds present, Z.
- Code today: UTCTime 13 characters, GeneralizedTime 15; month 1..12, day 1..days in month, hour 0..23, minute 0..59, second 0..59.
- Spec goes in: spec/certificates/encoding_spec.cr

(each raises MalformedEncoding "a time field is out of range" unless noted) month 01 and 12 read, 00 and 13 refused; day 01 and the month's last day read, 00 and last+1 refused (Feb 30 asserted); hour 00 and 23 read, 24 refused; minute 59 read, 60 refused; second 59 read, 60 refused; UTCTime of 12 and 14 characters raise "a UTCTime is YYMMDDHHMMSSZ"; GeneralizedTime of 14 and 16 characters (and a fractional second) raise "a GeneralizedTime is YYYYMMDDHHMMSSZ"; a letter in a digit place raises "a time has a character that is not a digit".

### CERT-12

**PEM text limit of 4 MiB (RFC 7468)**

- Feature and source: `PEM.decode_blocks`. `src/beryl/encoding/privacy_enhanced_mail.cr:22-32`.
- Standard: RFC 7468 sets none; Beryl bound.
- Code today: 4,194,304 bytes (`PEM::LARGEST_TEXT_BYTESIZE`).
- Spec goes in: spec/certificates/encoding_spec.cr

smallest valid empty text returns no blocks; largest valid 4,194,304 bytes accepted (a block padded with surrounding text); below n/a; 4,194,305 bytes raises `Encoding::LimitExceeded` "the PEM text has 4194305 bytes; the limit is 4194304".

### CERT-13

**PEM label characters (RFC 7468 3)**

- Feature and source: `encapsulation_label`. `src/beryl/encoding/privacy_enhanced_mail.cr:78-89`.
- Standard: RFC 7468 3: label is printable ASCII other than `-`, words separated by one space or hyphen.
- Code today: A-Z, a-z, 0-9, space, `-`, `#`; boundary line ends in `-----`.
- Spec goes in: spec/certificates/encoding_spec.cr

BEGIN lines with the labels `X509 CRL` and `RSA PRIVATE KEY` (five hyphens, BEGIN, a space, the label, five hyphens) read; a BEGIN line with an empty label reads with label "" (pin today's behavior or refuse it); a label with `_` or `.` raises MalformedEncoding "a label with characters RFC 7468 does not allow (line 1)"; a line not ending in five hyphens raises "a malformed encapsulation boundary (line 1)".

### CERT-14

**PEM base64 padding and canonical form (RFC 7468 3, RFC 4648 4)**

- Feature and source: `decode_base64`. `src/beryl/encoding/privacy_enhanced_mail.cr:91-107`.
- Standard: RFC 7468 3 (strict parsers), RFC 4648 3.5 canonical encoding.
- Code today: body length a multiple of 4, `=` only in the last 2 places, padding bits zero.
- Spec goes in: spec/certificates/encoding_spec.cr

`AQID` (no padding) and `AQ==` (two) read; `AQI=` (one) reads; `AQ=` (3 characters) raises "a block's base64 is not padded to whole groups (before line N)"; `A===` raises the same; `AR==` (padding bits set) raises "a block's base64 is not in its canonical form (before line N)".

### CERT-15

**explicit certificate version v2 (RFC 5280 4.1.2.1)**

- Feature and source: version reading in `Certificate#read_certificate`. `src/beryl/certificates/certificate.cr:109-121`; v3 required in `src/beryl/certificates/chain_verification.cr:195-197`.
- Standard: RFC 5280 4.1.2.1: v1 (0, omitted), v2 (1), v3 (2).
- Code today: explicit 1..2; 0 written out refused.
- Spec goes in: spec/certificates/encoding_spec.cr

explicit 1 (v2) parses with `version == 2`; explicit 2 (v3) parses with `version == 3`; explicit 0 raises "an explicit version 1" (asserted); explicit 3 raises "a certificate version other than v1, v2 or v3" (asserted). Also: a v2 certificate in a path is refused with `LeafProfileViolation` "version 2; certificates must be version 3".

### CERT-16

**certificate serial number of at most 20 octets (RFC 5280 4.1.2.2)**

- Feature and source: `ChainVerification.serial_number_violation`. `src/beryl/certificates/chain_verification.cr:232-240`.
- Standard: RFC 5280 4.1.2.2: positive, at most 20 octets.
- Code today: 1..20 octets of magnitude (a leading 0x00 sign byte not counted); zero and negative refused.
- Spec goes in: new spec/certificates/chain_verification_limits_spec.cr using spec/support/test_certificate_authority.cr

smallest valid serial 1 (`0x01`) accepted; largest valid 20 octets with the high bit set (21 bytes with the 0x00 sign byte) accepted; 0 refused with `LeafProfileViolation` "... a serial number of zero"; 21 octets of magnitude refused with `LeafProfileViolation` "... a serial number longer than 20 bytes"; negative refused "a negative serial number". Assert the reason and message, not only the verdict.

### CERT-17

**validity window edges with the failure reason (RFC 5280 4.1.2.5)**

- Feature and source: `Certificate#valid_at?`, leaf check. `src/beryl/certificates/certificate.cr:252-256`, `src/beryl/certificates/chain_verification.cr:148-150`.
- Standard: RFC 5280 4.1.2.5: valid from notBefore through notAfter inclusive.
- Code today: inclusive, fractions of the validation time dropped.
- Spec goes in: spec/certificates/chain_verification_limits_spec.cr (new)

time = notBefore accepted; time = notAfter accepted; notBefore - 1 s raises `VerificationFailed` with `LeafExpiredOrNotYetValid`; notAfter + 1 s the same; notAfter + 0.5 s accepted (fraction dropped). Through `WebPkiVerifier`, the outside cases end with `certificate_expired`.

### CERT-18

**each certificate extension at most once (RFC 5280 4.2)**

- Feature and source: `decode_extensions`. `src/beryl/certificates/certificate.cr:183-189`.
- Standard: RFC 5280 4.2: "A certificate MUST NOT include more than one instance of a particular extension."
- Code today: same.
- Spec goes in: spec/certificates/encoding_spec.cr

one keyUsage parses; two keyUsage extensions raise `MalformedCertificate` "... the extension 2.5.29.15 appears twice (RFC 5280 §4.2)".

### CERT-19

**extensions list of at least one extension, v3 only (RFC 5280 4.1, 4.1.2.9)**

- Feature and source: `read_certificate`. `src/beryl/certificates/certificate.cr:130-145`.
- Standard: RFC 5280 4.1: `Extensions ::= SEQUENCE SIZE (1..MAX)`; 4.1.2.9: v3 only; 4.1.2.8: unique identifiers v2 or v3.
- Code today: same.
- Spec goes in: spec/certificates/encoding_spec.cr

a v3 certificate with 1 extension parses; an empty `[3]` SEQUENCE raises "an empty extensions list"; extensions on a v2 certificate raise "extensions in a certificate older than version 3"; a unique identifier on a v1 certificate raises "a unique identifier in a version 1 certificate".

### CERT-20

**pathLenConstraint edges and a negative value (RFC 5280 4.2.1.9)**

- Feature and source: `ExtensionDecoding.basic_constraints`, `path_violation`. `src/beryl/certificates/extensions.cr:51-62`, `src/beryl/certificates/chain_verification.cr:511-519`.
- Standard: RFC 5280 4.2.1.9 (pathLenConstraint 0..MAX), 6.1.4(l), (m).
- Code today: negative refused; non-self-issued intermediates below an issuer <= pathLen.
- Spec goes in: spec/certificates/chain_verification_limits_spec.cr (new)

root pathLen 1 with 1 intermediate accepted; root pathLen 1 with 2 intermediates refused with `NoTrustedPath` whose message contains "allows 1 intermediates below it, the path has 2"; pathLen 0 with 0 intermediates accepted; pathLen 0 with 1 refused with the same message shape; pathLen -1 raises `MalformedCertificate` "... a negative path length constraint".

### CERT-21

**keyUsage BIT STRING length (RFC 5280 4.2.1.3)**

- Feature and source: `ExtensionDecoding.key_usage`. `src/beryl/certificates/extensions.cr:64-73`.
- Standard: RFC 5280 4.2.1.3: KeyUsage bits 0..8; at least one bit set.
- Code today: at most 16 bits (literal `16`), message "a key usage with more than 9 bits"; bits 9..15 read and ignored.
- Spec goes in: spec/certificates/encoding_spec.cr

1 bit (digitalSignature) reads; 9 bits (decipherOnly, `0x03 0x03 0x07 0x80 0x80`) reads with DecipherOnly; 16 bits reads (bits 9..15 ignored; or decide to refuse past 9 and align the message); 17 bits raises "a key usage with more than 9 bits"; 0 bits raises "a key usage with no bit set (RFC 5280 §4.2.1.3)" (asserted).

### CERT-22

**extendedKeyUsage of at least one purpose (RFC 5280 4.2.1.12)**

- Feature and source: `common_profile_violation`. `src/beryl/certificates/chain_verification.cr:220-222`.
- Standard: RFC 5280 4.2.1.12: `ExtKeyUsageSyntax ::= SEQUENCE SIZE (1..MAX)`.
- Code today: empty refused.
- Spec goes in: spec/certificates/chain_verification_limits_spec.cr (new)

leaf with 1 purpose (serverAuth) accepted for ServerAuthentication; leaf with an empty EKU refused with `LeafProfileViolation` "... an extended key usage extension with no purpose".

### CERT-23

**subjectAltName of at least one name (RFC 5280 4.2.1.6)**

- Feature and source: `common_profile_violation`, `leaf_profile_violation`. `src/beryl/certificates/chain_verification.cr:223-225`, `:321-333`.
- Standard: RFC 5280 4.2.1.6: `GeneralNames ::= SEQUENCE SIZE (1..MAX)`.
- Code today: empty refused; missing SAN refused for server authentication.
- Spec goes in: spec/certificates/chain_verification_limits_spec.cr (new)

1 dNSName accepted; an empty SAN refused (`ExtensionDecoding` raises "an empty GeneralNames" at parse, or `LeafProfileViolation` "a subject alternative name extension with no name"; the spec pins which); no SAN refused with "no subject alternative name".

### CERT-24

**iPAddress name constraint of 8 or 32 bytes (RFC 5280 4.2.1.10)**

- Feature and source: `NameConstraintCheck.malformed_constraint_reason`. `src/beryl/certificates/name_constraint_check.cr:62-80`.
- Standard: RFC 5280 4.2.1.10: IPv4 constraint 8 octets, IPv6 32 octets (address and mask).
- Code today: 8 or 32 bytes, contiguous mask.
- Spec goes in: spec/certificates/chain_verification_limits_spec.cr (new)

8 and 32 bytes with contiguous masks accepted; 7, 9, 31 and 33 bytes make the issuer unusable: `NoTrustedPath` whose message contains "an iPAddress constraint of N bytes"; a non-contiguous mask "an iPAddress constraint whose mask is not contiguous".

### CERT-25

**name constraint comparison budget of 250,000 (RFC 5280 6.1.4(g))**

- Feature and source: `NameConstraintCheck#count_comparison`. `src/beryl/certificates/chain_verification.cr:91,100`, `src/beryl/certificates/name_constraint_check.cr:182-185`.
- Standard: none set; Beryl bound against quadratic name-constraint work.
- Code today: 250,000 (`ChainVerification::Limits#largest_name_constraint_comparison_count`).
- Spec goes in: spec/certificates/chain_verification_limits_spec.cr (new)

with the limit set to N (say 4) and a chain needing exactly N comparisons, verification succeeds; with one more needed it raises `VerificationFailed` with `BudgetExceeded` "path building stopped at its budget: name constraint comparisons"; a default-limit case with 1 comparison passes.

### CERT-26

**path depth of 8 intermediates (RFC 5280 6.1)**

- Feature and source: `PathSearch#find`. `src/beryl/certificates/chain_verification.cr:81,95,439`.
- Standard: none set; Beryl bound.
- Code today: 8 (`ChainVerification::Limits#largest_path_depth`).
- Spec goes in: spec/certificates/chain_verification_limits_spec.cr (new)

a leaf with 8 intermediates to a root verifies; with 9 it raises `VerificationFailed` with `NoTrustedPath`; with 0 intermediates (leaf issued by the root) verifies. Use `largest_path_depth: 2` for a fast variant (2 verifies, 3 refused).

### CERT-27

**signature check budget of 100 (RFC 5280 6.1)**

- Feature and source: `PathSearch#signature_verifies?`. `src/beryl/certificates/chain_verification.cr:83,96,493-509`.
- Standard: none set; Beryl bound.
- Code today: 100 (`largest_signature_check_count`).
- Spec goes in: spec/certificates/issuer_name_fallback_spec.cr

a chain needing exactly N signature checks under `largest_signature_check_count: N` verifies; one needing N + 1 raises `VerificationFailed` with `BudgetExceeded` "path building stopped at its budget: N signatures checked".

### CERT-28

**verification time budget of 50 ms (RFC 5280 6.1)**

- Feature and source: `PathSearch#check_time`. `src/beryl/certificates/chain_verification.cr:85,97,467-470`.
- Standard: none set; Beryl bound.
- Code today: 50 ms (`largest_elapsed_time`), measured with `Time.instant` directly.
- Spec goes in: spec/certificates/chain_verification_limits_spec.cr (new)

needs a clock seam (an injectable instant source). With an injected clock: elapsed exactly 50 ms continues; 50 ms + 1 ns raises `VerificationFailed` with `BudgetExceeded` "path building stopped at its budget: 50.0 ms elapsed"; a zero budget refuses at the first check.

### CERT-29

**presented certificate count of 64 (RFC 5280 6.1)**

- Feature and source: `ChainVerification#verify`. `src/beryl/certificates/chain_verification.cr:87,98,135-140`.
- Standard: none set; Beryl bound.
- Code today: 64, leaf included (`largest_presented_certificate_count`).
- Spec goes in: spec/certificates/chain_verification_limits_spec.cr (new)

leaf + 63 intermediates passes the count check (then fails or passes on path, assert the reason is not `TooManyCertificates`); leaf + 64 raises `VerificationFailed` with `TooManyCertificates` "65 certificates of N bytes were presented; the limits are 64 and 65536"; leaf alone (1) passes.

### CERT-30

**presented chain size of 65,536 bytes (RFC 5280 6.1)**

- Feature and source: same check. `src/beryl/certificates/chain_verification.cr:89,99,135-140`.
- Standard: none set; Beryl bound.
- Code today: 65,536 bytes (`largest_presented_bytesize`).
- Spec goes in: spec/certificates/chain_verification_limits_spec.cr (new)

with `largest_presented_bytesize:` set to the exact size of a leaf + intermediate chain, verification proceeds (reason not `TooManyCertificates`); with that size less one it raises `TooManyCertificates`.

### CERT-31

**caller's intermediate bound with its failure message (RFC 5280 6.1.1)**

- Feature and source: `path_violation`. `src/beryl/certificates/chain_verification.cr:520-523`.
- Standard: RFC 5280 6.1.1(k) max_path_length input.
- Code today: `largest_intermediate_count:` argument, self-issued not counted.
- Spec goes in: spec/certificates/chain_verification_limits_spec.cr (new)

N = 1 with 1 intermediate verifies; N = 1 with 2 raises `NoTrustedPath` whose message contains "the path has 2 intermediates; at most 1 were allowed"; N = 0 with 0 verifies and with 1 refused (x509-limbo asserts verdicts only).

### CERT-32

**CRL size limit of 16 MiB (RFC 5280 5)**

- Feature and source: `CertificateRevocationList.new`. `src/beryl/certificates/certificate_revocation_list.cr:26`, `:39-53`.
- Standard: none set; Beryl bound.
- Code today: 16,777,216 bytes (`CertificateRevocationList::DEFAULT_LIMITS`).
- Spec goes in: new spec/certificates/certificate_revocation_list_spec.cr

a CRL at a custom `limits: DER::Limits.new(largest_input_bytesize: S)` equal to its size parses; S - 1 raises `MalformedCertificate` "the CRL is malformed: the input has S bytes; the limit is S - 1"; assert the default constant equals 16 MiB.

### CERT-33

**CRL thisUpdate and nextUpdate edges (RFC 5280 5.1.2.4, 5.1.2.5, 6.3.3)**

- Feature and source: `CertificateRevocationList#unusable_reason`. `src/beryl/certificates/certificate_revocation_list.cr:139-169`.
- Standard: RFC 5280 6.3.3(a)(2): use the CRL when nextUpdate is after the current time.
- Code today: thisUpdate <= time <= nextUpdate, whole seconds.
- Spec goes in: spec/certificates/certificate_revocation_list_spec.cr (new)

time = thisUpdate usable; thisUpdate - 1 s returns "the CRL is not yet in effect (thisUpdate is after the validation time)"; time = nextUpdate usable; nextUpdate + 1 s returns "the CRL is out of date (nextUpdate is before the validation time)"; through `verify` each outside case raises `VerificationFailed` with `Revoked`.

### CERT-42

**inner and outer signature algorithm must match (RFC 5280 4.1.1.2)**

- Feature and source: Certificate.new refuses a certificate whose tbsCertificate.signature differs from signatureAlgorithm. Source: src/beryl/certificates/certificate.cr:156-159.
- Standard: RFC 5280 4.1.1.2: the signatureAlgorithm field MUST contain the same algorithm identifier as the signature field in the sequence tbsCertificate.
- Code today: a byte-for-byte comparison of the two encoded AlgorithmIdentifiers; a mismatch raises Beryl::Certificates::MalformedCertificate "the signature algorithm differs inside and outside the signed part (RFC 5280 §4.1.1.2)". No spec.
- Spec goes in: spec/certificates/encoding_spec.cr

| Case | Value | Expected |
|---|---|---|
| valid | identical identifiers (sha256WithRSAEncryption with NULL parameters both places) | read |
| refused | the inner identifier ecdsa-with-SHA256, the outer ecdsa-with-SHA384 | MalformedCertificate with the message above |
| refused | the same OID, parameters NULL inside and absent outside (one encoding byte apart) | MalformedCertificate with the message above |

### CERT-43

**unknown critical extension refused with its reason (RFC 5280 4.2)**

- Feature and source: ChainVerification refuses a certificate with a critical extension outside Certificate::LIST_OF_UNDERSTOOD_EXTENSIONS. Source: src/beryl/certificates/certificate.cr:57-73,231-233, src/beryl/certificates/chain_verification.cr:197-199.
- Standard: RFC 5280 4.2: a certificate-using system MUST reject the certificate if it encounters a critical extension it does not recognize.
- Code today: has_unknown_critical_extension? gives the reason "an unknown critical extension". x509-limbo asserts only the verdict, never this reason.
- Spec goes in: spec/certificates/encoding_spec.cr (or a new spec/certificates/chain_verification_spec.cr)

| Case | Value | Expected |
|---|---|---|
| valid | an unknown extension marked non-critical on the leaf and on an intermediate | chain verifies |
| valid | basicConstraints and keyUsage marked critical on an intermediate | chain verifies |
| refused | the same unknown extension marked critical, on the leaf; on an intermediate | VerificationFailed whose message names "an unknown critical extension" |

### CERT-44

**issuer profile reasons (cA, critical basicConstraints, keyCertSign) (RFC 5280 4.2.1.9)**

- Feature and source: ChainVerification.issuer_profile_violation and intermediate_profile_violation. Source: src/beryl/certificates/chain_verification.cr:244-302.
- Standard: RFC 5280 4.2.1.9: CAs MUST include basicConstraints marked critical with cA TRUE; 4.2.1.3: keyCertSign MUST be set when key usage is present on a CA certificate; 6.1.4(k), (n).
- Code today: reasons such as "a key usage without keyCertSign" (line 253); x509-limbo asserts only the verdict.
- Spec goes in: spec/certificates/issuer_name_fallback_spec.cr (or a new spec/certificates/chain_verification_spec.cr)

| Case | Value | Expected |
|---|---|---|
| valid | an intermediate with critical basicConstraints cA TRUE and keyCertSign | chain verifies |
| refused | the same intermediate with basicConstraints non-critical | VerificationFailed naming the basic constraints reason |
| refused | cA FALSE | VerificationFailed naming the cA reason |
| refused | key usage present without keyCertSign | VerificationFailed "a key usage without keyCertSign" |

## RFC requirements the code does not implement

MUST and SHOULD clauses the code does not meet at the base commit, each with its gap issue.

- **RFC 8446 4.2 (MUST):** a recognized extension that has no place in a ClientHello (for example oid_filters, 48) must end the handshake with illegal_parameter; the server ignores it (`src/beryl/tls/server_handshake.cr:348-386`). Gap: [#142](https://github.com/amberframework/beryl/issues/142) (MISS-1).
- **SP 800-38D 5.2.1.2 and Appendix C (shall):** 32-bit and 64-bit GCM tags are accepted with no message-length or decryption-count limit (`src/beryl/crypto/v1/advanced_encryption_standard_in_galois_counter_mode.cr:34-36,52-56`). Gap: [#185](https://github.com/amberframework/beryl/issues/185) (CRYPTO-42).
- **SP 800-38D 8.3 (shall):** with a nonce other than 96 bits, no more than 2^32 encryptions under one key; no count is kept (`src/beryl/crypto/v1/advanced_encryption_standard_in_galois_counter_mode.cr:96-98`). Gap: [#186](https://github.com/amberframework/beryl/issues/186) (CRYPTO-43).

Not required of Beryl, recorded so nobody looks for them:

- RFC 5280 4.1.2.5: UTCTime through 2049 and GeneralizedTime from 2050 is a rule for CAs; the reader accepts either form for any year (`src/beryl/encoding/distinguished_encoding_rules.cr:528-553`).
- RFC 6960 (OCSP) and RFC 6066 8 (OCSP stapling, status_request): not implemented; revocation is by CRLs the caller passes.
- RFC 8879 (certificate compression): not implemented.
- RFC 8446 4.2.10 (0-RTT): never accepted or sent; a server skips refused early data within its budget.
- RFC 5280 5.2.4 delta CRLs and 5.2.5 issuingDistributionPoint: not understood; a CRL that marks one critical is unusable (fails closed). CRLs are not fetched from distribution points.
- RFC 9525 6.2 SRV-ID and URI-ID: not supported (optional).
- RFC 7748 X448 and RFC 8032 Ed448: not implemented. RFC 2104 3 discourages HMAC keys shorter than the hash output; `HMAC` accepts any key, the empty one included.
- TLS 1.2 and older: not implemented, by design.
