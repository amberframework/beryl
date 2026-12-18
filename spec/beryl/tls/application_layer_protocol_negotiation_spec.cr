require "../../spec_helper"

private alias TLS = Beryl::TLS
private alias Messages = Beryl::TLS::Messages
private alias ExtensionCodec = Beryl::TLS::Messages::ExtensionCodec
private alias KeyKind = TestCertificateAuthority::KeyKind

# A minimal TLS 1.3 server that places *list_of_encrypted_extensions* in its
# EncryptedExtensions message, so the client's ALPN selection checks
# (RFC 7301 §3.1) can be exercised at every edge.
private class AlpnSelectionServer
  HASH  = TLS::HashAlgorithm::SHA256
  SUITE = TLS::CipherSuite::TLS_AES_128_GCM_SHA256

  @transcript = TLS::TranscriptHash.new

  def initialize(io : IO, @list_of_encrypted_extensions : Array(Messages::Extension))
    @record_layer = TLS::RecordLayer.new(io)
    @certified_key = TlsHarness.authority.issue(KeyKind::P256)
    @randomness = TLS::HandshakeRandomness.new
  end

  def perform : Nil
    client_hello_message = @record_layer.read_handshake_message
    client_hello = Messages::ClientHello.decode(Messages.unwrap(client_hello_message)[1])
    @transcript.add(client_hello_message)
    list_of_shares = ExtensionCodec.decode_client_key_shares(client_hello.extension(TLS::ExtensionType::KeyShare) || raise "no key_share")
    client_share = list_of_shares.find { |entry| entry.group_value == TLS::NamedGroup::X25519.value } || raise "no X25519 share"
    key_exchange = TLS::KeyExchange.generate(TLS::NamedGroup::X25519, @randomness)

    server_hello = Messages::ServerHello.new(@randomness.random_bytes(32), client_hello.legacy_session_id, SUITE.value, [
      Messages::Extension.new(TLS::ExtensionType::KeyShare.value,
        ExtensionCodec.encode_server_key_share(ExtensionCodec::KeyShareEntry.new(key_exchange.group.value, key_exchange.public_key_bytes))),
      Messages::Extension.new(TLS::ExtensionType::SupportedVersions.value, ExtensionCodec.encode_selected_version(TLS::ProtocolVersion::TLS_1_3)),
    ]).encode
    @record_layer.write_handshake(server_hello)
    @transcript.add(server_hello)

    schedule = TLS::KeySchedule.new(HASH)
    schedule.enter_handshake_stage(key_exchange.shared_secret(client_share.key_exchange))
    handshake_digest = @transcript.digest(HASH)
    client_handshake_secret = schedule.client_handshake_traffic_secret(handshake_digest)
    server_handshake_secret = schedule.server_handshake_traffic_secret(handshake_digest)
    @record_layer.write_protection = TLS::RecordProtection.new(SUITE, server_handshake_secret)
    @record_layer.read_protection = TLS::RecordProtection.new(SUITE, client_handshake_secret)

    write_and_record(Messages::EncryptedExtensions.new(@list_of_encrypted_extensions).encode)
    list_of_entries = @certified_key.list_of_certificates.map { |certificate| Messages::CertificateEntry.new(certificate.encoded, [] of Messages::Extension) }
    write_and_record(Messages::CertificateMessage.new(Bytes.empty, list_of_entries).encode)
    content = Messages::CertificateVerify.signed_content(@transcript.digest(HASH), is_server: true)
    scheme = TLS::SignatureScheme::EcdsaSecp256r1Sha256
    write_and_record(Messages::CertificateVerify.new(scheme.value, @certified_key.sign(scheme, content, @randomness)).encode)
    write_and_record(Messages::Finished.new(TLS::KeySchedule.finished_verify_data(HASH, server_handshake_secret, @transcript.digest(HASH))).encode)
    @record_layer.flush

    finished_message = @record_layer.read_handshake_message
    handshake_type, body = Messages.unwrap(finished_message)
    raise "expected Finished, got #{handshake_type}" unless handshake_type == TLS::HandshakeType::Finished
    finished = Messages::Finished.decode(body, HASH.bytesize)
    unless TLS::KeySchedule.finished_matches?(HASH, client_handshake_secret, @transcript.digest(HASH), finished.verify_data)
      raise "client Finished did not verify"
    end
  end

  private def write_and_record(message : Bytes) : Nil
    @record_layer.write_handshake(message)
    @transcript.add(message)
  end
end

# Runs a Beryl client offering *client_protocols* against `AlpnSelectionServer`
# replying with *alpn_extension_contents* in EncryptedExtensions.
private def run_alpn_selection_handshake(client_protocols : Array(String), alpn_extension_contents : Bytes) : {TLS::Socket::Client | Exception, Nil | Exception}
  client_io, server_io = UNIXSocket.pair
  server_result = Channel(Nil | Exception).new(1)
  spawn do
    extension = Messages::Extension.new(TLS::ExtensionType::ApplicationLayerProtocolNegotiation.value, alpn_extension_contents)
    AlpnSelectionServer.new(server_io, [extension]).perform
    server_result.send(nil)
  rescue error
    server_result.send(error)
  ensure
    server_io.close
  end
  client_context = TlsHarness.client_context
  client_context.alpn_protocols = client_protocols
  client = begin
    TLS::Socket::Client.new(client_io, client_context, sync_close: true, hostname: "localhost")
  rescue error
    client_io.close
    error
  end
  server = server_result.receive
  {client, server}
end

describe "Beryl::TLS Application-Layer Protocol Negotiation limits (RFC 7301 §3.1)" do
  describe "ExtensionCodec.decode_protocol_names" do
    it "decodes the smallest (1-byte name, 2-byte list) and largest (255-byte name, 65,535-byte list) valid values" do
      smallest = ExtensionCodec.encode_protocol_names(["h"])
      smallest.should eq(Bytes[0x00, 0x02, 0x01, 'h'.ord.to_u8])
      ExtensionCodec.decode_protocol_names(smallest).should eq(["h"])

      largest_name = "a" * 255
      encoded_largest_name = ExtensionCodec.encode_protocol_names([largest_name])
      encoded_largest_name.size.should eq(2 + 1 + 255)
      ExtensionCodec.decode_protocol_names(encoded_largest_name).should eq([largest_name])

      # 255 names of 255 bytes (255 * 256 = 65,280 bytes) + 1 name of 254 bytes
      # (255 bytes) = 65,535 bytes, filling the 2-byte protocol_name_list length.
      largest_list = Array(String).new(255, largest_name) << ("b" * 254)
      encoded_largest_list = ExtensionCodec.encode_protocol_names(largest_list)
      encoded_largest_list.size.should eq(2 + 65_535)
      ExtensionCodec.decode_protocol_names(encoded_largest_list).should eq(largest_list)

      overlong_list = Array(String).new(256, largest_name)
      expect_raises(ArgumentError, /\Aa vector of 65536 bytes in a two-byte length\z/) do
        ExtensionCodec.encode_protocol_names(overlong_list)
      end
    end

    it "refuses a protocol_name_list below 2 bytes or a 0-byte ProtocolName (decode_error)" do
      empty_list = Bytes[0x00, 0x00]
      error = expect_raises(TLS::Error, /\Aa vector of 0 bytes, below its minimum of 2\z/) do
        ExtensionCodec.decode_protocol_names(empty_list)
      end
      error.alert_description.should eq(TLS::AlertDescription::DecodeError)

      one_byte_list = Bytes[0x00, 0x01, 0x00]
      error = expect_raises(TLS::Error, /\Aa vector of 1 bytes, below its minimum of 2\z/) do
        ExtensionCodec.decode_protocol_names(one_byte_list)
      end
      error.alert_description.should eq(TLS::AlertDescription::DecodeError)

      zero_length_name = Bytes[0x00, 0x02, 0x00, 0x00]
      error = expect_raises(TLS::Error, /\Aa vector of 0 bytes, below its minimum of 1\z/) do
        ExtensionCodec.decode_protocol_names(zero_length_name)
      end
      error.alert_description.should eq(TLS::AlertDescription::DecodeError)
    end

    it "refuses truncated or trailing bytes (decode_error)" do
      truncated = Bytes[0x00, 0x03, 0x02, 'h'.ord.to_u8]
      error = expect_raises(TLS::Error, /\Aa structure needs 3 bytes, 2 are left\z/) do
        ExtensionCodec.decode_protocol_names(truncated)
      end
      error.alert_description.should eq(TLS::AlertDescription::DecodeError)

      with_trailing_byte = ExtensionCodec.encode_protocol_names(["h2"]) + Bytes[0x00]
      error = expect_raises(TLS::Error, /\A1 bytes after the end of a structure\z/) do
        ExtensionCodec.decode_protocol_names(with_trailing_byte)
      end
      error.alert_description.should eq(TLS::AlertDescription::DecodeError)
    end
  end

  describe "client ALPN reply check in EncryptedExtensions" do
    it "accepts exactly one offered protocol name" do
      client, server = run_alpn_selection_handshake(["http/1.1", "h2"], ExtensionCodec.encode_protocol_names(["h2"]))
      begin
        raise client if client.is_a?(Exception)
        raise server if server.is_a?(Exception)
        client.alpn_protocol.should eq("h2")
      ensure
        client.close if client.is_a?(TLS::Socket::Client) && !client.closed?
      end
    end

    it "refuses an empty protocol_name_list (0 names, decode_error)" do
      client, server = run_alpn_selection_handshake(["http/1.1", "h2"], Bytes[0x00, 0x00])
      begin
        if client.is_a?(TLS::Error)
          client.message.should eq("a vector of 0 bytes, below its minimum of 2")
          client.alert_description.should eq(TLS::AlertDescription::DecodeError)
        else
          fail "expected Beryl::TLS::Error, got #{client.inspect}"
        end
        if server.is_a?(TLS::PeerAlert)
          server.alert_description.should eq(TLS::AlertDescription::DecodeError)
        else
          fail "expected Beryl::TLS::PeerAlert, got #{server.inspect}"
        end
      ensure
        client.close if client.is_a?(TLS::Socket::Client) && !client.closed?
      end
    end

    it "refuses two offered protocol names (illegal_parameter)" do
      client, server = run_alpn_selection_handshake(["http/1.1", "h2"], ExtensionCodec.encode_protocol_names(["http/1.1", "h2"]))
      begin
        if client.is_a?(TLS::Error)
          client.message.should eq("the server selected an ALPN protocol that was not offered")
          client.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
        else
          fail "expected Beryl::TLS::Error, got #{client.inspect}"
        end
        if server.is_a?(TLS::PeerAlert)
          server.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
        else
          fail "expected Beryl::TLS::PeerAlert, got #{server.inspect}"
        end
      ensure
        client.close if client.is_a?(TLS::Socket::Client) && !client.closed?
      end
    end

    it "refuses one protocol name that the client did not offer (illegal_parameter)" do
      client, server = run_alpn_selection_handshake(["http/1.1", "h2"], ExtensionCodec.encode_protocol_names(["spdy/3"]))
      begin
        if client.is_a?(TLS::Error)
          client.message.should eq("the server selected an ALPN protocol that was not offered")
          client.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
        else
          fail "expected Beryl::TLS::Error, got #{client.inspect}"
        end
        if server.is_a?(TLS::PeerAlert)
          server.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
        else
          fail "expected Beryl::TLS::PeerAlert, got #{server.inspect}"
        end
      ensure
        client.close if client.is_a?(TLS::Socket::Client) && !client.closed?
      end
    end

    it "refuses an ALPN extension when the client offered none (unsupported_extension)" do
      client, server = run_alpn_selection_handshake([] of String, ExtensionCodec.encode_protocol_names(["h2"]))
      begin
        if client.is_a?(TLS::Error)
          client.message.should eq("the server sent extension 16, which the client did not offer")
          client.alert_description.should eq(TLS::AlertDescription::UnsupportedExtension)
        else
          fail "expected Beryl::TLS::Error, got #{client.inspect}"
        end
        if server.is_a?(TLS::PeerAlert)
          server.alert_description.should eq(TLS::AlertDescription::UnsupportedExtension)
        else
          fail "expected Beryl::TLS::PeerAlert, got #{server.inspect}"
        end
      ensure
        client.close if client.is_a?(TLS::Socket::Client) && !client.closed?
      end
    end
  end

  describe "Context ALPN protocol name length limits" do
    it "accepts 1-byte and 255-byte names and an empty protocol list on client and server contexts" do
      [TLS::Context::Client.new, TLS::Context::Server.new].each do |context|
        smallest = "h"
        largest = "a" * 255

        context.alpn_protocol = smallest
        context.list_of_alpn_protocols.should eq([smallest])

        context.alpn_protocol = largest
        context.list_of_alpn_protocols.should eq([largest])

        context.alpn_protocols = [smallest, largest]
        context.list_of_alpn_protocols.should eq([smallest, largest])

        context.list_of_alpn_protocols = [largest, smallest]
        context.list_of_alpn_protocols.should eq([largest, smallest])

        context.alpn_protocols = [] of String
        context.list_of_alpn_protocols.should be_empty

        context.list_of_alpn_protocols = [] of String
        context.list_of_alpn_protocols.should be_empty
      end
    end

    it "refuses an empty (0-byte) or 256-byte name on every setter without mutating the previous list" do
      overlong_ascii = "a" * 256
      # 255 Unicode characters, 256 UTF-8 bytes: bytesize governs the wire length.
      overlong_utf8 = ("a" * 254) + "\u{00e9}"
      overlong_utf8.size.should eq(255)
      overlong_utf8.bytesize.should eq(256)

      [TLS::Context::Client.new, TLS::Context::Server.new].each do |context|
        context.alpn_protocols = ["h2"]

        expect_raises(ArgumentError, /\Aan ALPN protocol name must be 1 to 255 bytes, not 0\z/) do
          context.alpn_protocol = ""
        end
        expect_raises(ArgumentError, /\Aan ALPN protocol name must be 1 to 255 bytes, not 0\z/) do
          context.alpn_protocols = ["h2", ""]
        end
        expect_raises(ArgumentError, /\Aan ALPN protocol name must be 1 to 255 bytes, not 0\z/) do
          context.list_of_alpn_protocols = [""]
        end

        [overlong_ascii, overlong_utf8].each do |overlong|
          expect_raises(ArgumentError, /\Aan ALPN protocol name must be 1 to 255 bytes, not 256\z/) do
            context.alpn_protocol = overlong
          end
          expect_raises(ArgumentError, /\Aan ALPN protocol name must be 1 to 255 bytes, not 256\z/) do
            context.alpn_protocols = ["h2", overlong]
          end
          expect_raises(ArgumentError, /\Aan ALPN protocol name must be 1 to 255 bytes, not 256\z/) do
            context.list_of_alpn_protocols = [overlong]
          end
        end

        context.list_of_alpn_protocols.should eq(["h2"])
      end
    end
  end
end
