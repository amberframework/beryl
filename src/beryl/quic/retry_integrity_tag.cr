require "../crypto"

module Beryl::QUIC
  # The QUIC version 1 Retry integrity key and nonce (RFC 9001 §5.8). They
  # are published, so the tag proves only that the Retry was not corrupted
  # and that its sender saw the client's Initial.
  private RETRY_INTEGRITY_KEY   = Bytes[0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e]
  private RETRY_INTEGRITY_NONCE = Bytes[0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb]

  # Returns the 16-byte Retry Integrity Tag (RFC 9001 §5.8) of a Retry
  # packet answering a client whose Initial carried
  # *original_destination_connection_id*: AES-128-GCM under the fixed key
  # and nonce over nothing, with the Retry Pseudo-Packet (the ODCID with
  # its one-byte length, then *retry_packet_without_tag*) as associated
  # data. A server appends it to the packet; a client compares it.
  def self.retry_integrity_tag(original_destination_connection_id : Bytes, retry_packet_without_tag : Bytes) : Bytes
    if original_destination_connection_id.size > 255
      raise ArgumentError.new("a connection ID of #{original_destination_connection_id.size} bytes")
    end
    pseudo_packet = Bytes.new(1 + original_destination_connection_id.size + retry_packet_without_tag.size)
    pseudo_packet[0] = original_destination_connection_id.size.to_u8
    original_destination_connection_id.copy_to(pseudo_packet + 1)
    retry_packet_without_tag.copy_to(pseudo_packet + (1 + original_destination_connection_id.size))
    Crypto::V1::AESGCM.new(RETRY_INTEGRITY_KEY).encrypt(Bytes.empty, nonce: RETRY_INTEGRITY_NONCE, associated_data: pseudo_packet)
  end
end
