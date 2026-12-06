require "../tls/error"

module Beryl::QUIC
  # A QUIC handshake failed. `alert_description` is the TLS alert, and
  # `transport_error_code` the QUIC error the transport closes the
  # connection with: CRYPTO_ERROR, `0x0100` plus the alert (RFC 9001 §4.8),
  # for everything but the few failures RFC 9001 makes a
  # PROTOCOL_VIOLATION (§4.1.3, §8.4).
  class HandshakeError < TLS::Error
    # The QUIC transport error code PROTOCOL_VIOLATION (RFC 9000 §20.1).
    PROTOCOL_VIOLATION = 0x0a_u64
    # The first CRYPTO_ERROR code; the alert is added to it (RFC 9001 §4.8).
    CRYPTO_ERROR_BASE = 0x0100_u64

    getter transport_error_code : UInt64

    def initialize(message : String, alert_description : TLS::AlertDescription = TLS::AlertDescription::InternalError,
                   transport_error_code : UInt64? = nil)
      super(message, alert_description)
      @transport_error_code = transport_error_code || CRYPTO_ERROR_BASE + alert_description.value
    end
  end
end
