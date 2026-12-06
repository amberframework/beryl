require "./tls"
require "./quic/encryption_level"
require "./quic/handshake_error"
require "./quic/header_protection_key"
require "./quic/packet_protection"
require "./quic/retry_integrity_tag"
require "./quic/endpoint_secrets"
require "./quic/installed_keys"
require "./quic/server_handshake"

# The cryptographic half of QUIC version 1 (RFC 9001): the initial secrets,
# packet and header protection, key update, and a TLS 1.3 server handshake
# that carries its messages as CRYPTO data instead of records.
#
# Everything here is sans-IO. A QUIC transport (such as Mica's) frames the
# bytes `ServerHandshake` produces into CRYPTO frames, hands it the client's
# CRYPTO bytes in order, and seals and opens packets with the
# `PacketProtection` objects it installs. Keys never leave Beryl as bytes.
module Beryl::QUIC
end
