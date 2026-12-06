require "./encryption_level"
require "./packet_protection"

module Beryl::QUIC
  # The packet protection of one encryption level, both directions, as
  # `ServerHandshake#take_list_of_installed_keys` hands it to the transport.
  # The transport owns both objects from then on and wipes them when it
  # discards the level.
  record InstalledKeys, level : EncryptionLevel, read_protection : PacketProtection, write_protection : PacketProtection
end
