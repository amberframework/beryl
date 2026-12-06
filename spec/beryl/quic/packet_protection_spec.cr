require "../../spec_helper"

# RFC 9001 Appendix A, copied from https://www.rfc-editor.org/rfc/rfc9001.txt.
private module Rfc9001Appendix
  DESTINATION_CONNECTION_ID = "8394c8f03e515708".hexbytes

  CLIENT_INITIAL_SECRET = "c00cf151ca5be075ed0ebfb5c80323c42d6b7db67881289af4008f1f6c357aea".hexbytes
  CLIENT_KEY            = "1f369613dd76d5467730efcbe3b1a22d".hexbytes
  CLIENT_IV             = "fa044b2f42a3fd3b46fb255c".hexbytes
  CLIENT_HP             = "9f50449e04a0e810283a1e9933adedd2".hexbytes
  SERVER_INITIAL_SECRET = "3c199828fd139efd216c155ad844cc81fb82fa8d7446fa7d78be803acdda951b".hexbytes
  SERVER_KEY            = "cf3a5331653c364c88f0f379b6067e37".hexbytes
  SERVER_IV             = "0ac1493ca1905853b0bba03e".hexbytes
  SERVER_HP             = "c206b8d9b9f0f37644430b490eeaa314".hexbytes
  INITIAL_SECRET        = "7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44".hexbytes

  # A.2: the client's unprotected header (packet number 2) and its mask.
  CLIENT_INITIAL_HEADER = "c300000001088394c8f03e5157080000449e00000002".hexbytes
  CLIENT_INITIAL_SAMPLE = "d1b1c98dd7689fb8ec11d242b123dc9b".hexbytes
  CLIENT_INITIAL_MASK   = "437b9aec36".hexbytes
  # A.2: the CRYPTO frame, padded with PADDING frames to 1162 bytes.
  CLIENT_INITIAL_CRYPTO_FRAME = <<-HEX.delete("\n").hexbytes
    060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868
    04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578
    616d706c652e636f6dff01000100000a00080006001d00170018001000070005
    04616c706e000500050100000000003300260024001d00209370b2c9caa47fba
    baf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400
    0d0010000e0403050306030203080408050806002d00020101001c0002400100
    3900320408ffffffffffffffff05048000ffff07048000ffff08011001048000
    75300901100f088394c8f03e51570806048000ffff
    HEX
  CLIENT_INITIAL_PAYLOAD_BYTESIZE = 1162
  CLIENT_INITIAL_PROTECTED_PACKET = <<-HEX.delete("\n").hexbytes
    c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11
    d242b123dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f63300099f399
    1c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c
    8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df6212
    30c83711b39343fa028cea7f7fb5ff89eac2308249a02252155e2347b63d58c5
    457afd84d05dfffdb20392844ae812154682e9cf012f9021a6f0be17ddd0c208
    4dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec
    4e15daf8500a6ef69ec4e3feb6b1d98e610ac8b7ec3faf6ad760b7bad1db4ba3
    485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db
    059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c
    7b4378e846d29f37ed7b4ea9ec5d82e7961b7f25a9323851f681d582363aa5f8
    9937f5a67258bf63ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556
    be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c74
    68449a13d8e3b95811a198f3491de3e7fe942b330407abf82a4ed7c1b311663a
    c69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00
    f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632
    291d6a418211cc2962e20fe47feb3edf330f2c603a9d48c0fcb5699dbfe58964
    25c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd
    14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ff
    ef132eef2fa09346aee33c28eb130ff28f5b766953334113211996d20011a198
    e3fc433f9f2541010ae17c1bf202580f6047472fb36857fe843b19f5984009dd
    c324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73
    203a4a13e96f5432ec0fd4a1ee65accdd5e3904df54c1da510b0ff20dcc0c77f
    cb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450e
    fc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03ade
    a2e1fbc5aa463d08ca19896d2bf59a071b851e6c239052172f296bfb5e724047
    90a2181014f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2
    162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f4
    40591f355e12d439ff150aab7613499dbd49adabc8676eef023b15b65bfc5ca0
    6948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e
    8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0
    be79e2fb8f5d5fbbe2e30ecadd220723c8c0aea8078cdfcb3868263ff8f09400
    54da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab
    760d58a606654f9f4400e8b38591356fbf6425aca26dc85244259ff2b19c41b9
    f96f3ca9ec1dde434da7d2d392b905ddf3d1f9af93d1af5950bd493f5aa731b4
    056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd4684064
    7e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241
    e221af44860018ab0856972e194cd934
    HEX

  # A.3: the server's header (packet number 1, two bytes) and its mask.
  SERVER_INITIAL_HEADER  = "c1000000010008f067a5502a4262b50040750001".hexbytes
  SERVER_INITIAL_SAMPLE  = "2cd0991cd25b0aac406a5816b6394100".hexbytes
  SERVER_INITIAL_MASK    = "2ec0d8356a".hexbytes
  SERVER_INITIAL_PAYLOAD = <<-HEX.delete("\n").hexbytes
    02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739
    88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94
    0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00
    020304
    HEX
  SERVER_INITIAL_PROTECTED_PACKET = <<-HEX.delete("\n").hexbytes
    cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a
    5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3
    dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84
    022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4
    2158407dd074ee
    HEX

  # A.4: the Retry packet, its last 16 bytes the integrity tag.
  RETRY_PACKET = "ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba".hexbytes

  # A.5: a ChaCha20-Poly1305 short header packet.
  CHACHA20_SECRET        = "9ac312a7f877468ebe69422748ad00a15443f18203a07d6060f688f30f21632b".hexbytes
  CHACHA20_KEY           = "c6d98ff3441c3fe1b2182094f69caa2ed4b716b65488960a7a984979fb23e1c8".hexbytes
  CHACHA20_IV            = "e0459b3474bdd0e44a41c144".hexbytes
  CHACHA20_HP            = "25a282b9e82f06f21f488917a4fc8f1b73573685608597d0efcb076b0ab7a7a4".hexbytes
  CHACHA20_KU            = "1223504755036d556342ee9361d253421a826c9ecdf3c7148684b36b714881f9".hexbytes
  CHACHA20_PACKET_NUMBER = 654_360_564_u64
  CHACHA20_NONCE         = "e0459b3474bdd0e46d417eb0".hexbytes
  CHACHA20_HEADER        = "4200bff4".hexbytes
  CHACHA20_PLAINTEXT     = "01".hexbytes
  CHACHA20_CIPHERTEXT    = "655e5cd55c41f69080575d7999c25a5bfb".hexbytes
  CHACHA20_SAMPLE        = "5e5cd55c41f69080575d7999c25a5bfb".hexbytes
  CHACHA20_MASK          = "aefefe7d03".hexbytes
  CHACHA20_PACKET        = "4cfe4189655e5cd55c41f69080575d7999c25a5bfb".hexbytes
end

# Seals *payload* behind *header* and applies header protection, as a QUIC
# transport does (RFC 9001 §5.4.1); the packet number is the header's last
# *packet_number_bytesize* bytes.
private def protect_packet(protection : Beryl::QUIC::PacketProtection, header : Bytes, packet_number : UInt64,
                           packet_number_bytesize : Int32, payload : Bytes) : Bytes
  protected_payload = protection.seal(packet_number, header, payload)
  packet = Bytes.new(header.size + protected_payload.size)
  header.copy_to(packet)
  protected_payload.copy_to(packet + header.size)
  packet_number_offset = header.size - packet_number_bytesize
  mask = protection.header_protection_mask(packet[packet_number_offset + 4, 16])
  is_long_header = packet[0] & 0x80 != 0
  packet[0] ^= mask[0] & (is_long_header ? 0x0f_u8 : 0x1f_u8)
  packet_number_bytesize.times { |index| packet[packet_number_offset + index] ^= mask[1 + index] }
  packet
end

# Removes header protection from *packet*, whose packet number starts at
# *packet_number_offset*, and opens it. Returns the packet number and the
# payload, or nil when it fails authentication.
private def unprotect_packet(protection : Beryl::QUIC::PacketProtection, packet : Bytes, packet_number_offset : Int32) : {UInt64, Bytes}?
  unprotected = packet.dup
  mask = protection.header_protection_mask(unprotected[packet_number_offset + 4, 16])
  is_long_header = unprotected[0] & 0x80 != 0
  unprotected[0] ^= mask[0] & (is_long_header ? 0x0f_u8 : 0x1f_u8)
  packet_number_bytesize = (unprotected[0] & 0x03) + 1
  packet_number = 0_u64
  packet_number_bytesize.times do |index|
    unprotected[packet_number_offset + index] ^= mask[1 + index]
    packet_number = (packet_number << 8) | unprotected[packet_number_offset + index]
  end
  header_bytesize = packet_number_offset + packet_number_bytesize
  payload = protection.open(packet_number, unprotected[0, header_bytesize], unprotected[header_bytesize..])
  payload ? {packet_number, payload} : nil
end

private def client_initial_payload : Bytes
  payload = Bytes.new(Rfc9001Appendix::CLIENT_INITIAL_PAYLOAD_BYTESIZE)
  Rfc9001Appendix::CLIENT_INITIAL_CRYPTO_FRAME.copy_to(payload)
  payload
end

describe Beryl::QUIC::PacketProtection do
  describe "RFC 9001 Appendix A.1, keys" do
    it "derives the initial secrets and their key, IV and header protection key" do
      hash = Beryl::TLS::HashAlgorithm::SHA256
      initial_secret = hash.extract(Rfc9001Appendix::DESTINATION_CONNECTION_ID, salt: Beryl::QUIC::PacketProtection::INITIAL_SALT)
      initial_secret.should eq(Rfc9001Appendix::INITIAL_SECRET)
      Beryl::TLS::KeySchedule.expand_label(hash, initial_secret, "client in", Bytes.empty, 32).should eq(Rfc9001Appendix::CLIENT_INITIAL_SECRET)
      Beryl::TLS::KeySchedule.expand_label(hash, initial_secret, "server in", Bytes.empty, 32).should eq(Rfc9001Appendix::SERVER_INITIAL_SECRET)
      {
        {Rfc9001Appendix::CLIENT_INITIAL_SECRET, Rfc9001Appendix::CLIENT_KEY, Rfc9001Appendix::CLIENT_IV, Rfc9001Appendix::CLIENT_HP},
        {Rfc9001Appendix::SERVER_INITIAL_SECRET, Rfc9001Appendix::SERVER_KEY, Rfc9001Appendix::SERVER_IV, Rfc9001Appendix::SERVER_HP},
      }.each do |secret, key, iv, hp|
        Beryl::TLS::KeySchedule.expand_label(hash, secret, "quic key", Bytes.empty, 16).should eq(key)
        Beryl::TLS::KeySchedule.expand_label(hash, secret, "quic iv", Bytes.empty, 12).should eq(iv)
        Beryl::TLS::KeySchedule.expand_label(hash, secret, "quic hp", Bytes.empty, 16).should eq(hp)
      end
    end

    it "builds the server's pair from the client's Destination Connection ID: read with the client's keys, write with the server's" do
      read_protection, write_protection = Beryl::QUIC::PacketProtection.initial_pair_for_server(Rfc9001Appendix::DESTINATION_CONNECTION_ID)
      {
        {read_protection, Rfc9001Appendix::CLIENT_KEY, Rfc9001Appendix::CLIENT_IV},
        {write_protection, Rfc9001Appendix::SERVER_KEY, Rfc9001Appendix::SERVER_IV},
      }.each do |protection, key, iv|
        protection.cipher_suite.should eq(Beryl::TLS::CipherSuite::TLS_AES_128_GCM_SHA256)
        header = "c3".hexbytes
        # Packet number 0: the nonce is the IV itself.
        expected = Beryl::Crypto::V1::AESGCM.new(key).encrypt("payload".to_slice, nonce: iv, associated_data: header)
        protection.seal(0_u64, header, "payload".to_slice).should eq(expected)
      end
      # AES-ECB of the samples with each hp key (A.2 and A.3).
      read_protection.header_protection_mask(Rfc9001Appendix::CLIENT_INITIAL_SAMPLE).should eq(Rfc9001Appendix::CLIENT_INITIAL_MASK)
      write_protection.header_protection_mask(Rfc9001Appendix::SERVER_INITIAL_SAMPLE).should eq(Rfc9001Appendix::SERVER_INITIAL_MASK)
    end
  end

  describe "RFC 9001 Appendix A.2, client Initial" do
    it "protects the client's payload into the published packet" do
      client_protection = Beryl::QUIC::PacketProtection.new(Beryl::TLS::CipherSuite::TLS_AES_128_GCM_SHA256, Rfc9001Appendix::CLIENT_INITIAL_SECRET)
      packet = protect_packet(client_protection, Rfc9001Appendix::CLIENT_INITIAL_HEADER, 2_u64, 4, client_initial_payload)
      packet.should eq(Rfc9001Appendix::CLIENT_INITIAL_PROTECTED_PACKET)
    end

    it "opens the published packet with the server's read protection" do
      read_protection, _ = Beryl::QUIC::PacketProtection.initial_pair_for_server(Rfc9001Appendix::DESTINATION_CONNECTION_ID)
      packet_number_offset = Rfc9001Appendix::CLIENT_INITIAL_HEADER.size - 4
      opened = unprotect_packet(read_protection, Rfc9001Appendix::CLIENT_INITIAL_PROTECTED_PACKET, packet_number_offset)
      opened.should eq({2_u64, client_initial_payload})
    end
  end

  describe "RFC 9001 Appendix A.3, server Initial" do
    it "protects the server's payload into the published packet with the server's write protection" do
      _, write_protection = Beryl::QUIC::PacketProtection.initial_pair_for_server(Rfc9001Appendix::DESTINATION_CONNECTION_ID)
      packet = protect_packet(write_protection, Rfc9001Appendix::SERVER_INITIAL_HEADER, 1_u64, 2, Rfc9001Appendix::SERVER_INITIAL_PAYLOAD)
      packet.should eq(Rfc9001Appendix::SERVER_INITIAL_PROTECTED_PACKET)
    end

    it "opens the published packet with the server's keys" do
      server_protection = Beryl::QUIC::PacketProtection.new(Beryl::TLS::CipherSuite::TLS_AES_128_GCM_SHA256, Rfc9001Appendix::SERVER_INITIAL_SECRET)
      packet_number_offset = Rfc9001Appendix::SERVER_INITIAL_HEADER.size - 2
      opened = unprotect_packet(server_protection, Rfc9001Appendix::SERVER_INITIAL_PROTECTED_PACKET, packet_number_offset)
      opened.should eq({1_u64, Rfc9001Appendix::SERVER_INITIAL_PAYLOAD})
    end
  end

  describe "RFC 9001 Appendix A.5, ChaCha20-Poly1305 short header packet" do
    it "derives the key, IV, header protection key and key update secret" do
      hash = Beryl::TLS::HashAlgorithm::SHA256
      secret = Rfc9001Appendix::CHACHA20_SECRET
      Beryl::TLS::KeySchedule.expand_label(hash, secret, "quic key", Bytes.empty, 32).should eq(Rfc9001Appendix::CHACHA20_KEY)
      Beryl::TLS::KeySchedule.expand_label(hash, secret, "quic iv", Bytes.empty, 12).should eq(Rfc9001Appendix::CHACHA20_IV)
      Beryl::TLS::KeySchedule.expand_label(hash, secret, "quic hp", Bytes.empty, 32).should eq(Rfc9001Appendix::CHACHA20_HP)
      Beryl::TLS::KeySchedule.expand_label(hash, secret, "quic ku", Bytes.empty, 32).should eq(Rfc9001Appendix::CHACHA20_KU)
    end

    it "seals with the published nonce and ciphertext" do
      protection = Beryl::QUIC::PacketProtection.new(Beryl::TLS::CipherSuite::TLS_CHACHA20_POLY1305_SHA256, Rfc9001Appendix::CHACHA20_SECRET)
      protection.seal(Rfc9001Appendix::CHACHA20_PACKET_NUMBER, Rfc9001Appendix::CHACHA20_HEADER, Rfc9001Appendix::CHACHA20_PLAINTEXT)
        .should eq(Rfc9001Appendix::CHACHA20_CIPHERTEXT)
      expected = Beryl::Crypto::V1::ChaCha20Poly1305.new(Rfc9001Appendix::CHACHA20_KEY)
        .encrypt(Rfc9001Appendix::CHACHA20_PLAINTEXT, nonce: Rfc9001Appendix::CHACHA20_NONCE, associated_data: Rfc9001Appendix::CHACHA20_HEADER)
      expected.should eq(Rfc9001Appendix::CHACHA20_CIPHERTEXT)
    end

    it "computes the published header protection mask" do
      protection = Beryl::QUIC::PacketProtection.new(Beryl::TLS::CipherSuite::TLS_CHACHA20_POLY1305_SHA256, Rfc9001Appendix::CHACHA20_SECRET)
      protection.header_protection_mask(Rfc9001Appendix::CHACHA20_SAMPLE).should eq(Rfc9001Appendix::CHACHA20_MASK)
      mask = Bytes.new(5, 0xaa_u8)
      protection.header_protection_mask(Rfc9001Appendix::CHACHA20_SAMPLE, into: mask)
      mask.should eq(Rfc9001Appendix::CHACHA20_MASK)
    end

    it "writes the AES header protection mask into caller storage" do
      read_protection, _ = Beryl::QUIC::PacketProtection.initial_pair_for_server(Rfc9001Appendix::DESTINATION_CONNECTION_ID)
      mask = Bytes.new(5, 0xaa_u8)
      read_protection.header_protection_mask(Rfc9001Appendix::CLIENT_INITIAL_SAMPLE, into: mask)
      mask.should eq(Rfc9001Appendix::CLIENT_INITIAL_MASK)
      expect_raises(Beryl::Crypto::OutputSizeMismatch) { read_protection.header_protection_mask(Rfc9001Appendix::CLIENT_INITIAL_SAMPLE, into: Bytes.new(4)) }
    end

    it "protects the packet into the published 21 bytes and opens it again" do
      protection = Beryl::QUIC::PacketProtection.new(Beryl::TLS::CipherSuite::TLS_CHACHA20_POLY1305_SHA256, Rfc9001Appendix::CHACHA20_SECRET)
      # The packet number is sent on 3 bytes (49140); the nonce uses all of it.
      protected_payload = protection.seal(Rfc9001Appendix::CHACHA20_PACKET_NUMBER, Rfc9001Appendix::CHACHA20_HEADER, Rfc9001Appendix::CHACHA20_PLAINTEXT)
      packet = Bytes.new(Rfc9001Appendix::CHACHA20_HEADER.size + protected_payload.size)
      Rfc9001Appendix::CHACHA20_HEADER.copy_to(packet)
      protected_payload.copy_to(packet + Rfc9001Appendix::CHACHA20_HEADER.size)
      mask = protection.header_protection_mask(packet[1 + 4, 16])
      packet[0] ^= mask[0] & 0x1f
      3.times { |index| packet[1 + index] ^= mask[1 + index] }
      packet.should eq(Rfc9001Appendix::CHACHA20_PACKET)

      unprotected = packet.dup
      unprotected[0] ^= mask[0] & 0x1f
      3.times { |index| unprotected[1 + index] ^= mask[1 + index] }
      unprotected[0, 4].should eq(Rfc9001Appendix::CHACHA20_HEADER)
      protection.open(Rfc9001Appendix::CHACHA20_PACKET_NUMBER, unprotected[0, 4], unprotected[4..]).should eq(Rfc9001Appendix::CHACHA20_PLAINTEXT)
    end
  end

  describe "#next_generation" do
    it "moves the secret forward with quic ku and keeps the header protection key" do
      suite = Beryl::TLS::CipherSuite::TLS_CHACHA20_POLY1305_SHA256
      protection = Beryl::QUIC::PacketProtection.new(suite, Rfc9001Appendix::CHACHA20_SECRET)
      next_protection = protection.next_generation
      updated_by_hand = Beryl::QUIC::PacketProtection.new(suite, Rfc9001Appendix::CHACHA20_KU)
      header = Rfc9001Appendix::CHACHA20_HEADER
      next_protection.seal(7_u64, header, "after the update".to_slice).should eq(updated_by_hand.seal(7_u64, header, "after the update".to_slice))
      next_protection.seal(7_u64, header, "after the update".to_slice).should_not eq(protection.seal(7_u64, header, "after the update".to_slice))
      # The key phase changes the packet key only (RFC 9001 §6).
      next_protection.header_protection_mask(Rfc9001Appendix::CHACHA20_SAMPLE).should eq(Rfc9001Appendix::CHACHA20_MASK)
      updated_by_hand.header_protection_mask(Rfc9001Appendix::CHACHA20_SAMPLE).should_not eq(Rfc9001Appendix::CHACHA20_MASK)
    end

    it "keeps the shared header protection key until the last generation is wiped" do
      protection = Beryl::QUIC::PacketProtection.new(Beryl::TLS::CipherSuite::TLS_AES_256_GCM_SHA384, Bytes.new(48, 7_u8))
      next_protection = protection.next_generation
      mask = protection.header_protection_mask(Rfc9001Appendix::CLIENT_INITIAL_SAMPLE)
      protection.wipe
      expect_raises(Beryl::Crypto::KeyWiped) { protection.seal(0_u64, Bytes.empty, Bytes.empty) }
      expect_raises(Beryl::Crypto::KeyWiped) { protection.header_protection_mask(Rfc9001Appendix::CLIENT_INITIAL_SAMPLE) }
      next_protection.header_protection_mask(Rfc9001Appendix::CLIENT_INITIAL_SAMPLE).should eq(mask)
      next_protection.wipe
      expect_raises(Beryl::Crypto::KeyWiped) { next_protection.header_protection_mask(Rfc9001Appendix::CLIENT_INITIAL_SAMPLE) }
      expect_raises(Beryl::Crypto::KeyWiped) { next_protection.next_generation }
    end
  end

  describe "#confidentiality_limit and #integrity_limit" do
    it "states the RFC 9001 §6.6 limits of each cipher suite" do
      secret = Bytes.new(48, 3_u8)
      aes_128 = Beryl::QUIC::PacketProtection.new(Beryl::TLS::CipherSuite::TLS_AES_128_GCM_SHA256, secret[0, 32])
      aes_256 = Beryl::QUIC::PacketProtection.new(Beryl::TLS::CipherSuite::TLS_AES_256_GCM_SHA384, secret)
      chacha20 = Beryl::QUIC::PacketProtection.new(Beryl::TLS::CipherSuite::TLS_CHACHA20_POLY1305_SHA256, secret[0, 32])
      aes_128.confidentiality_limit.should eq(8_388_608_u64)
      aes_128.integrity_limit.should eq(4_503_599_627_370_496_u64)
      aes_256.confidentiality_limit.should eq(8_388_608_u64)
      aes_256.integrity_limit.should eq(4_503_599_627_370_496_u64)
      chacha20.confidentiality_limit.should eq(4_611_686_018_427_387_904_u64)
      chacha20.integrity_limit.should eq(68_719_476_736_u64)
    end

    it "keeps the limits across a key update" do
      protection = Beryl::QUIC::PacketProtection.new(Beryl::TLS::CipherSuite::TLS_CHACHA20_POLY1305_SHA256, Rfc9001Appendix::CHACHA20_SECRET)
      next_protection = protection.next_generation
      next_protection.confidentiality_limit.should eq(protection.confidentiality_limit)
      next_protection.integrity_limit.should eq(protection.integrity_limit)
    end
  end

  describe "#open" do
    it "returns nil when any bit of the payload, the tag or the header was flipped" do
      {Beryl::TLS::CipherSuite::TLS_AES_128_GCM_SHA256, Beryl::TLS::CipherSuite::TLS_AES_256_GCM_SHA384,
       Beryl::TLS::CipherSuite::TLS_CHACHA20_POLY1305_SHA256}.each do |suite|
        protection = Beryl::QUIC::PacketProtection.new(suite, Bytes.new(suite.hash_algorithm.bytesize, 3_u8))
        header = "c3000000010000".hexbytes
        sealed = protection.seal(9_u64, header, "a short payload".to_slice)
        protection.open(9_u64, header, sealed).should eq("a short payload".to_slice)
        {0, sealed.size // 2, sealed.size - 1}.each do |index|
          tampered = sealed.dup
          tampered[index] ^= 0x01
          protection.open(9_u64, header, tampered).should be_nil
        end
        tampered_header = header.dup
        tampered_header[0] ^= 0x01
        protection.open(9_u64, tampered_header, sealed).should be_nil
        protection.open(10_u64, header, sealed).should be_nil
        protection.open(9_u64, header, sealed[0, 15]).should be_nil
      end
    end

    it "opens and seals into caller storage" do
      protection = Beryl::QUIC::PacketProtection.new(Beryl::TLS::CipherSuite::TLS_AES_128_GCM_SHA256, Rfc9001Appendix::SERVER_INITIAL_SECRET)
      header = Rfc9001Appendix::SERVER_INITIAL_HEADER
      storage = Bytes.new(200, 0xee_u8)
      written = protection.seal(1_u64, header, Rfc9001Appendix::SERVER_INITIAL_PAYLOAD, into: storage)
      written.should eq(Rfc9001Appendix::SERVER_INITIAL_PAYLOAD.size + 16)
      storage[0, written].should eq(protection.seal(1_u64, header, Rfc9001Appendix::SERVER_INITIAL_PAYLOAD))
      storage[written].should eq(0xee_u8)

      plaintext_storage = Bytes.new(150)
      protection.open(1_u64, header, storage[0, written], into: plaintext_storage).should eq(Rfc9001Appendix::SERVER_INITIAL_PAYLOAD.size)
      plaintext_storage[0, Rfc9001Appendix::SERVER_INITIAL_PAYLOAD.size].should eq(Rfc9001Appendix::SERVER_INITIAL_PAYLOAD)
      storage[3] ^= 0x80
      protection.open(1_u64, header, storage[0, written], into: plaintext_storage).should be_nil
      plaintext_storage[0, Rfc9001Appendix::SERVER_INITIAL_PAYLOAD.size].all?(&.zero?).should be_true
      expect_raises(Beryl::Crypto::OutputSizeMismatch) { protection.seal(1_u64, header, Bytes.new(10), into: Bytes.new(25)) }
    end
  end
end

describe "Beryl::QUIC.retry_integrity_tag" do
  it "computes the tag of the RFC 9001 Appendix A.4 Retry packet" do
    packet = Rfc9001Appendix::RETRY_PACKET
    Beryl::QUIC.retry_integrity_tag(Rfc9001Appendix::DESTINATION_CONNECTION_ID, packet[0, packet.size - 16]).should eq(packet[packet.size - 16, 16])
  end
end
