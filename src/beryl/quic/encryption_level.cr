module Beryl::QUIC
  # The encryption levels a QUIC handshake carries CRYPTO data at
  # (RFC 9001 §4.1.4). 0-RTT carries none, so it has no level here.
  enum EncryptionLevel
    Initial
    Handshake
    Application
  end
end
