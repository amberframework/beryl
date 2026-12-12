require "../../spec_helper"

private alias TLS = Beryl::TLS
private alias Messages = Beryl::TLS::Messages
private alias ExtensionCodec = Beryl::TLS::Messages::ExtensionCodec

# A minimal TLS 1.3 client that can attach extra extensions to its ClientHello
# (for RFC 8446 §4.2 #142) and complete the handshake with exact transcript
# hashes, or send a malformed post-handshake KeyUpdate record (for #122).
private class MinimalTls13Client
  SUITE = TLS::CipherSuite::TLS_AES_128_GCM_SHA256
  HASH  = TLS::HashAlgorithm::SHA256

  getter record_layer : TLS::RecordLayer
  @transcript = TLS::TranscriptHash.new
  @client_app_secret = Bytes.empty
  @server_app_secret = Bytes.empty

  def initialize(io : IO)
    @record_layer = TLS::RecordLayer.new(io)
  end

  def handshake(extra_extensions : Array(Messages::Extension) = [] of Messages::Extension) : Nil
    key_exchange = TLS::X25519Exchange.new(Beryl::Crypto::V1::X25519::PrivateKey.generate)
    extensions = [
      Messages::Extension.new(
        TLS::ExtensionType::SupportedVersions.value,
        ExtensionCodec.encode_client_supported_versions([TLS::ProtocolVersion::TLS_1_3]),
      ),
      Messages::Extension.new(
        TLS::ExtensionType::SupportedGroups.value,
        ExtensionCodec.encode_u16_list([TLS::NamedGroup::X25519.value]),
      ),
      Messages::Extension.new(
        TLS::ExtensionType::KeyShare.value,
        ExtensionCodec.encode_client_key_shares([ExtensionCodec::KeyShareEntry.new(TLS::NamedGroup::X25519.value, key_exchange.public_key_bytes)]),
      ),
      Messages::Extension.new(
        TLS::ExtensionType::SignatureAlgorithms.value,
        ExtensionCodec.encode_u16_list([TLS::SignatureScheme::EcdsaSecp256r1Sha256.value]),
      ),
    ] + extra_extensions

    client_hello = Messages::ClientHello.new(
      random: Random::Secure.random_bytes(32),
      legacy_session_id: Bytes.empty,
      list_of_cipher_suites: [SUITE.value],
      list_of_extensions: extensions,
    )
    client_hello_message = client_hello.encode
    @record_layer.write_handshake(client_hello_message, legacy_record_version: TLS::ProtocolVersion::TLS_1_0)
    @record_layer.flush
    @transcript.add(client_hello_message)

    server_hello_message = @record_layer.read_handshake_message
    server_hello = Messages::ServerHello.decode(Messages.unwrap(server_hello_message)[1])
    @transcript.add(server_hello_message)

    server_share = ExtensionCodec.decode_server_key_share(
      server_hello.extension(TLS::ExtensionType::KeyShare) || raise "missing key_share"
    )
    shared_secret = key_exchange.shared_secret(server_share.key_exchange)
    key_exchange.wipe

    schedule = TLS::KeySchedule.new(HASH)
    schedule.enter_handshake_stage(shared_secret)
    handshake_digest = @transcript.digest(HASH)
    client_hs_secret = schedule.client_handshake_traffic_secret(handshake_digest)
    server_hs_secret = schedule.server_handshake_traffic_secret(handshake_digest)
    @record_layer.read_protection = TLS::RecordProtection.new(SUITE, server_hs_secret)
    @record_layer.write_protection = TLS::RecordProtection.new(SUITE, client_hs_secret)

    # Read EncryptedExtensions, Certificate, CertificateVerify, Finished.
    4.times do
      message = @record_layer.read_handshake_message
      @transcript.add(message)
    end

    server_finished_digest = @transcript.digest(HASH)
    schedule.enter_master_stage
    @client_app_secret = schedule.client_application_traffic_secret(server_finished_digest)
    @server_app_secret = schedule.server_application_traffic_secret(server_finished_digest)

    client_finished = Messages::Finished.new(
      TLS::KeySchedule.finished_verify_data(HASH, client_hs_secret, server_finished_digest)
    ).encode
    @record_layer.write_handshake(client_finished)
    @record_layer.flush

    @record_layer.read_protection = TLS::RecordProtection.new(SUITE, @server_app_secret)
    @record_layer.write_protection = TLS::RecordProtection.new(SUITE, @client_app_secret)
  end
end

private def run_minimal_client_handshake(extra_extensions : Array(Messages::Extension)) : TLS::Socket::Server | Exception
  client_io, server_io = UNIXSocket.pair
  server_context = TlsHarness.server_context
  server_context.session_ticket_count = 0
  server_result = Channel(TLS::Socket::Server | Exception).new(1)
  spawn do
    server_result.send(TLS::Socket::Server.new(server_io, server_context, sync_close: true))
  rescue error : Exception
    server_io.close
    server_result.send(error)
  end

  begin
    client = MinimalTls13Client.new(client_io)
    begin
      client.handshake(extra_extensions)
    rescue TLS::Error | IO::Error
      # When the server rejects the ClientHello it sends an alert and closes.
    end
    server_result.receive
  ensure
    client_io.close
  end
end

describe Beryl::TLS::KeyExchange do
  describe ".respond" do
    it "agrees on a shared secret for a valid 65-byte uncompressed secp256r1 key share (#109)" do
      alice = TLS::Secp256r1Exchange.new(Beryl::Crypto::V1::P256::PrivateKey.generate)
      bob = TLS::Secp256r1Exchange.new(Beryl::Crypto::V1::P256::PrivateKey.generate)

      shared = alice.shared_secret(bob.public_key_bytes)
      shared.size.should eq(32)
      shared.should eq(bob.shared_secret(alice.public_key_bytes))

      response = TLS::KeyExchange.respond(TLS::NamedGroup::Secp256r1, alice.public_key_bytes, TLS::HandshakeRandomness.new)
      response.server_key_exchange.size.should eq(65)
      response.shared_secret.should eq(alice.shared_secret(response.server_key_exchange))
    end

    context "at the boundary: exact 65-byte uncompressed 0x04 secp256r1 point (#109)" do
      it "accepts a 65-byte 0x04-prefixed point on both client and server" do
        alice = TLS::Secp256r1Exchange.new(Beryl::Crypto::V1::P256::PrivateKey.generate)
        bob = TLS::Secp256r1Exchange.new(Beryl::Crypto::V1::P256::PrivateKey.generate)

        valid_share = bob.public_key_bytes
        valid_share.size.should eq(65)
        valid_share[0].should eq(0x04_u8)

        alice.shared_secret(valid_share).size.should eq(32)
        response = TLS::KeyExchange.respond(TLS::NamedGroup::Secp256r1, valid_share, TLS::HandshakeRandomness.new)
        response.server_key_exchange.size.should eq(65)
        response.server_key_exchange[0].should eq(0x04_u8)
      end
    end

    context "just past the boundary: malformed lengths, compressed, wrong prefix, and off-curve shares (#109)" do
      it "refuses 64, 66, compressed, 1-byte infinity, and wrong-prefix shares with illegal_parameter" do
        alice = TLS::Secp256r1Exchange.new(Beryl::Crypto::V1::P256::PrivateKey.generate)
        bob_key = Beryl::Crypto::V1::P256::PrivateKey.generate
        valid_share = TLS::Secp256r1Exchange.new(bob_key).public_key_bytes

        short_64 = valid_share[0, 64]
        long_66 = Bytes.new(66)
        valid_share.copy_to(long_66)
        compressed_33 = bob_key.public_key.to_compressed
        compressed_33.size.should eq(33)
        wrong_prefix = valid_share.dup
        wrong_prefix[0] = 0x05_u8

        {short_64, long_66, compressed_33, Bytes[0x00_u8], wrong_prefix}.each do |bad_share|
          client_error = expect_raises(TLS::Error) { alice.shared_secret(bad_share) }
          client_error.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
          client_error.message.should eq("a secp256r1 share that is not an uncompressed point of 65 bytes")

          server_error = expect_raises(TLS::Error) do
            TLS::KeyExchange.respond(TLS::NamedGroup::Secp256r1, bad_share, TLS::HandshakeRandomness.new)
          end
          server_error.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
          server_error.message.should eq("a secp256r1 share that is not an uncompressed point of 65 bytes")
        end
      end

      it "refuses a 65-byte 0x04-prefixed point off the curve with exact illegal_parameter message" do
        alice = TLS::Secp256r1Exchange.new(Beryl::Crypto::V1::P256::PrivateKey.generate)
        valid_share = TLS::Secp256r1Exchange.new(Beryl::Crypto::V1::P256::PrivateKey.generate).public_key_bytes

        off_curve = valid_share.dup
        off_curve[64] ^= 0x01_u8
        expected = "a secp256r1 share off the curve: the bytes do not encode a P-256 public key"
        client_error = expect_raises(TLS::Error) { alice.shared_secret(off_curve) }
        client_error.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
        client_error.message.should eq(expected)

        server_error = expect_raises(TLS::Error) do
          TLS::KeyExchange.respond(TLS::NamedGroup::Secp256r1, off_curve, TLS::HandshakeRandomness.new)
        end
        server_error.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
        server_error.message.should eq(expected)
      end
    end
  end
end

describe Beryl::TLS::Messages::Finished do
  describe ".decode" do
    it "decodes Finished verify_data matching the negotiated hash length (#121)" do
      sha256_data = Bytes.new(32, 0xaa_u8)
      Messages::Finished.decode(sha256_data, 32).verify_data.should eq(sha256_data)
    end

    context "at the boundary: exact 32-byte SHA-256 and 48-byte SHA-384 lengths (#121)" do
      it "accepts exact 32-byte and 48-byte verify_data values" do
        sha256_data = Bytes.new(32, 0xaa_u8)
        sha384_data = Bytes.new(48, 0xbb_u8)
        Messages::Finished.decode(sha256_data, 32).verify_data.should eq(sha256_data)
        Messages::Finished.decode(sha384_data, 48).verify_data.should eq(sha384_data)
      end
    end

    context "just past the boundary: one byte shorter or longer than hash length (#121)" do
      it "refuses 0, 31, and 33 bytes for SHA-256 and 47 and 49 bytes for SHA-384 with decode_error" do
        {0, 31, 33}.each do |bad_size|
          error = expect_raises(TLS::Error) { Messages::Finished.decode(Bytes.new(bad_size, 0xaa_u8), 32) }
          error.alert_description.should eq(TLS::AlertDescription::DecodeError)
          error.message.should eq("a Finished of #{bad_size} bytes")
        end

        {47, 49}.each do |bad_size|
          error = expect_raises(TLS::Error) { Messages::Finished.decode(Bytes.new(bad_size, 0xbb_u8), 48) }
          error.alert_description.should eq(TLS::AlertDescription::DecodeError)
          error.message.should eq("a Finished of #{bad_size} bytes")
        end
      end
    end
  end
end

describe Beryl::TLS::Messages::KeyUpdate do
  describe ".decode" do
    it "decodes a valid 1-byte KeyUpdate body (#122)" do
      Messages::KeyUpdate.decode(Bytes[0_u8]).request.should eq(TLS::KeyUpdateRequest::UpdateNotRequested)
    end

    context "at the boundary: 1-byte KeyUpdate values 0 and 1 (#122)" do
      it "accepts both UpdateNotRequested (0) and UpdateRequested (1)" do
        Messages::KeyUpdate.decode(Bytes[0_u8]).request.should eq(TLS::KeyUpdateRequest::UpdateNotRequested)
        Messages::KeyUpdate.decode(Bytes[1_u8]).request.should eq(TLS::KeyUpdateRequest::UpdateRequested)
      end
    end

    context "just past the boundary: 0/2-byte bodies and request values 2 and 255 (#122)" do
      it "refuses 0 and 2-byte bodies with decode_error and values 2 and 255 with illegal_parameter" do
        empty_error = expect_raises(TLS::Error) { Messages::KeyUpdate.decode(Bytes.empty) }
        empty_error.alert_description.should eq(TLS::AlertDescription::DecodeError)
        empty_error.message.should eq("a KeyUpdate of 0 bytes")

        two_byte_error = expect_raises(TLS::Error) { Messages::KeyUpdate.decode(Bytes[0_u8, 0_u8]) }
        two_byte_error.alert_description.should eq(TLS::AlertDescription::DecodeError)
        two_byte_error.message.should eq("a KeyUpdate of 2 bytes")

        {2_u8, 255_u8}.each do |bad_value|
          error = expect_raises(TLS::Error) { Messages::KeyUpdate.decode(Bytes[bad_value]) }
          error.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
          error.message.should eq("a KeyUpdate request of #{bad_value}")
        end
      end
    end
  end
end

describe Beryl::TLS::Socket do
  describe "#update_keys" do
    it "updates traffic keys live without owing an answer when request_peer_update is false (#122)" do
      TlsHarness.connect(TlsHarness.server_context, TlsHarness.client_context) do |client_result, server_result|
        client = client_result.should be_a(TLS::Socket::Client)
        server = server_result.should be_a(TLS::Socket::Server)

        client.update_keys(request_peer_update: false)
        client.print "a\n"
        client.flush
        server.gets.should eq("a")
        server.print "b\n"
        server.flush
        client.gets.should eq("b")
        server.sent_key_update_count.should eq(0)
      end
    end

    context "at the boundary: live KeyUpdate with peer update requested (#122)" do
      it "updates keys and triggers exactly one peer KeyUpdate on the next write" do
        TlsHarness.connect(TlsHarness.server_context, TlsHarness.client_context) do |client_result, server_result|
          client = client_result.should be_a(TLS::Socket::Client)
          server = server_result.should be_a(TLS::Socket::Server)

          client.update_keys(request_peer_update: true)
          client.print "c\n"
          client.flush
          server.gets.should eq("c")
          server.print "d\n"
          server.flush
          client.gets.should eq("d")
          server.sent_key_update_count.should eq(1)
        end
      end
    end

    context "just past the boundary: trailing handshake data coalesced into a KeyUpdate record (#122)" do
      it "refuses a KeyUpdate followed by extra handshake data in the same protected record with unexpected_message" do
        client_io, server_io = UNIXSocket.pair
        server_context = TlsHarness.server_context
        server_context.session_ticket_count = 0
        server_result = Channel(TLS::Socket::Server | Exception).new(1)
        spawn do
          server_result.send(TLS::Socket::Server.new(server_io, server_context, sync_close: true))
        rescue error : Exception
          server_io.close
          server_result.send(error)
        end

        server : TLS::Socket::Server? = nil
        begin
          raw_client = MinimalTls13Client.new(client_io)
          raw_client.handshake
          received = server_result.receive
          connected_server = received.should be_a(TLS::Socket::Server)
          server = connected_server
          server_io.read_timeout = 2.seconds

          # Pack a KeyUpdate plus one trailing byte into a single Handshake record,
          # then half-close the client write side so a regression fails promptly
          # rather than blocking in server.read_byte.
          key_update_bytes = Messages::KeyUpdate.new(TLS::KeyUpdateRequest::UpdateNotRequested).encode
          coalesced = Bytes.new(key_update_bytes.size + 1)
          key_update_bytes.copy_to(coalesced)
          coalesced[-1] = 0x00_u8
          raw_client.record_layer.write_handshake(coalesced)
          raw_client.record_layer.flush
          client_io.close_write

          error = expect_raises(TLS::Error) { connected_server.read_byte }
          error.alert_description.should eq(TLS::AlertDescription::UnexpectedMessage)
          error.message.should eq("a KeyUpdate that does not end its record")
        ensure
          server.try(&.close)
          server_io.close unless server_io.closed?
          client_io.close unless client_io.closed?
        end
      end
    end
  end
end

describe Beryl::TLS::ServerHandshake do
  describe "#perform" do
    it "completes a handshake with standard ClientHello extensions (#142)" do
      received = run_minimal_client_handshake([] of Messages::Extension)
      server = received.should be_a(TLS::Socket::Server)
      server.close
    end

    context "at the boundary: unknown and GREASE extensions in ClientHello" do
      it "ignores unknown and GREASE extensions while completing the handshake (#142)" do
        extra_extensions = [
          Messages::Extension.new(0x7777_u16, Bytes[1_u8, 2_u8]),
          Messages::Extension.new(0x0a0a_u16, Bytes.empty),
        ]
        received = run_minimal_client_handshake(extra_extensions)
        server = received.should be_a(TLS::Socket::Server)
        server.close
      end
    end

    context "just past the boundary: oid_filters (48) in ClientHello" do
      it "refuses ClientHello carrying oid_filters (48) with illegal_parameter (#142)" do
        {Bytes.empty, Bytes[0_u8, 0_u8]}.each do |oid_filters_body|
          error = expect_raises(TLS::Error) do
            received = run_minimal_client_handshake([Messages::Extension.new(TLS::ExtensionType::OidFilters.value, oid_filters_body)])
            case received
            when Exception
              raise received
            else
              received.close
            end
          end
          error.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
          error.message.should eq("oid_filters is not allowed in a ClientHello")
        end
      end
    end
  end
end
