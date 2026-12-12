require "../../spec_helper"

private alias TLS = Beryl::TLS
private alias Messages = Beryl::TLS::Messages
private alias ExtensionCodec = Beryl::TLS::Messages::ExtensionCodec
private alias KeyKind = TestCertificateAuthority::KeyKind

# Captures the first ClientHello *context* writes when connecting to *hostname*.
private def capture_client_hello(hostname : String?, context : TLS::Context::Client = TlsHarness.client_context) : Messages::ClientHello
  client_io = TlsHarness::ScriptedIO.new(Bytes.empty)
  expect_raises(IO::EOFError) do
    TLS::Socket::Client.new(client_io, context, hostname: hostname)
  end
  record_layer = TLS::RecordLayer.new(IO::Memory.new(client_io.output.to_slice))
  handshake_type, body = Messages.unwrap(record_layer.read_handshake_message)
  handshake_type.should eq(TLS::HandshakeType::ClientHello)
  Messages::ClientHello.decode(body)
end

# A minimal TLS 1.3 server that places *list_of_encrypted_extensions* in its
# EncryptedExtensions message, so the client's server_name acknowledgment
# check (RFC 6066 §3) can be exercised at both edges.
private class ServerNameAckServer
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

# Runs a Beryl client against `ServerNameAckServer` with *server_name_contents*
# as the contents of the server's `server_name` extension in EncryptedExtensions.
private def run_server_name_ack_handshake(server_name_contents : Bytes) : {TLS::Socket::Client | Exception, Nil | Exception}
  client_io, server_io = UNIXSocket.pair
  server_result = Channel(Nil | Exception).new(1)
  spawn do
    extension = Messages::Extension.new(TLS::ExtensionType::ServerName.value, server_name_contents)
    ServerNameAckServer.new(server_io, [extension]).perform
    server_result.send(nil)
  rescue error
    server_result.send(error)
  ensure
    server_io.close
  end
  client = begin
    TLS::Socket::Client.new(client_io, TlsHarness.client_context, sync_close: true, hostname: "localhost")
  rescue error
    client_io.close
    error
  end
  server = server_result.receive
  {client, server}
end

describe "Beryl::TLS Server Name Indication limits (RFC 6066 §3)" do
  describe "ExtensionCodec.decode_server_name" do
    it "returns nil for an empty extension (server acknowledgment)" do
      ExtensionCodec.decode_server_name(Bytes.empty).should be_nil
    end

    it "decodes the smallest (1 byte) and largest valid host_name lengths" do
      ExtensionCodec.decode_server_name(ExtensionCodec.encode_server_name("a")).should eq("a")

      # Largest host_name that fits inside a 2-byte TLS extension_data vector
      # (2-byte list length + 1-byte name_type + 2-byte host_name length + 65,530 = 65,535).
      largest_in_extension = "a" * 65_530
      encoded_in_extension = ExtensionCodec.encode_server_name(largest_in_extension)
      encoded_in_extension.size.should eq(65_535)
      ExtensionCodec.decode_server_name(encoded_in_extension).should eq(largest_in_extension)

      # One step above the extension_data limit: a 65,531-byte host_name produces
      # 65,536 bytes of extension_data, which overflows the per-extension 2-byte length
      # in Messages.write_extensions.
      too_large_for_extension = ExtensionCodec.encode_server_name("a" * 65_531)
      too_large_for_extension.size.should eq(65_536)
      expect_raises(ArgumentError, /\Aa vector of 65536 bytes in a two-byte length\z/) do
        Messages.write_extensions(
          Messages::MessageWriter.new,
          [Messages::Extension.new(TLS::ExtensionType::ServerName.value, too_large_for_extension)]
        )
      end

      # Largest host_name that fits inside a 2-byte server_name_list vector
      # (1-byte name_type + 2-byte host_name length + 65,532 = 65,535).
      largest_in_list = "a" * 65_532
      encoded_in_list = ExtensionCodec.encode_server_name(largest_in_list)
      encoded_in_list.size.should eq(65_537)
      ExtensionCodec.decode_server_name(encoded_in_list).should eq(largest_in_list)

      # One step above the server_name_list limit: a 65,533-byte host_name overflows
      # the 2-byte server_name_list length in ExtensionCodec.encode_server_name.
      expect_raises(ArgumentError, /\Aa vector of 65536 bytes in a two-byte length\z/) do
        ExtensionCodec.encode_server_name("a" * 65_533)
      end
    end

    it "refuses an empty server_name_list or an empty host_name (decode_error)" do
      empty_list = Bytes[0x00, 0x00]
      error = expect_raises(TLS::Error, /\Aa vector of 0 bytes, below its minimum of 1\z/) do
        ExtensionCodec.decode_server_name(empty_list)
      end
      error.alert_description.should eq(TLS::AlertDescription::DecodeError)

      empty_host_name = Bytes[0x00, 0x03, 0x00, 0x00, 0x00]
      error = expect_raises(TLS::Error, /\Aa vector of 0 bytes, below its minimum of 1\z/) do
        ExtensionCodec.decode_server_name(empty_host_name)
      end
      error.alert_description.should eq(TLS::AlertDescription::DecodeError)
    end

    it "accepts bytes 0x21..0x7E and refuses 0x20 and 0x7F (decode_error)" do
      edges = String.new(Bytes[0x21_u8, 0x7E_u8])
      ExtensionCodec.decode_server_name(ExtensionCodec.encode_server_name(edges)).should eq("!~")

      [0x20_u8, 0x7F_u8].each do |byte|
        payload = Bytes[0x00, 0x04, 0x00, 0x00, 0x01, byte]
        error = expect_raises(TLS::Error, /\Aa host_name with bytes outside printable ASCII\z/) do
          ExtensionCodec.decode_server_name(payload)
        end
        error.alert_description.should eq(TLS::AlertDescription::DecodeError)
      end
    end

    it "skips unknown name types and refuses two host_name entries (illegal_parameter)" do
      writer = Messages::MessageWriter.new
      writer.write_vector16 do |list|
        list.write_u8(1)
        list.write_vector16("ignored".to_slice)
      end
      ExtensionCodec.decode_server_name(writer.to_slice).should be_nil

      mixed_writer = Messages::MessageWriter.new
      mixed_writer.write_vector16 do |list|
        list.write_u8(1)
        list.write_vector16("ignored".to_slice)
        list.write_u8(0)
        list.write_vector16("example.com".to_slice)
      end
      ExtensionCodec.decode_server_name(mixed_writer.to_slice).should eq("example.com")

      duplicate_writer = Messages::MessageWriter.new
      duplicate_writer.write_vector16 do |list|
        list.write_u8(0)
        list.write_vector16("a.example".to_slice)
        list.write_u8(0)
        list.write_vector16("b.example".to_slice)
      end
      error = expect_raises(TLS::Error, /\Atwo host_name entries\z/) do
        ExtensionCodec.decode_server_name(duplicate_writer.to_slice)
      end
      error.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
    end

    it "refuses truncated or trailing bytes (decode_error)" do
      truncated = Bytes[0x00, 0x04, 0x00, 0x00, 0x01]
      error = expect_raises(TLS::Error, /\Aa structure needs 4 bytes, 3 are left\z/) do
        ExtensionCodec.decode_server_name(truncated)
      end
      error.alert_description.should eq(TLS::AlertDescription::DecodeError)

      with_trailing_byte = ExtensionCodec.encode_server_name("a") + Bytes[0x00]
      error = expect_raises(TLS::Error, /\A1 bytes after the end of a structure\z/) do
        ExtensionCodec.decode_server_name(with_trailing_byte)
      end
      error.alert_description.should eq(TLS::AlertDescription::DecodeError)
    end
  end

  describe "client server_name extension in ClientHello" do
    it "sends a DNS hostname and strips a single trailing dot" do
      plain_hello = capture_client_hello("example.com")
      plain_extension = plain_hello.extension(TLS::ExtensionType::ServerName).should_not be_nil
      ExtensionCodec.decode_server_name(plain_extension).should eq("example.com")

      dotted_hello = capture_client_hello("example.com.")
      dotted_extension = dotted_hello.extension(TLS::ExtensionType::ServerName).should_not be_nil
      ExtensionCodec.decode_server_name(dotted_extension).should eq("example.com")
    end

    it "omits server_name for IPv4, IPv6, and absent hostnames" do
      capture_client_hello("127.0.0.1").extension(TLS::ExtensionType::ServerName).should be_nil
      capture_client_hello("::1").extension(TLS::ExtensionType::ServerName).should be_nil
      capture_client_hello(nil, TLS::Context::Client.insecure).extension(TLS::ExtensionType::ServerName).should be_nil
    end
  end

  describe "client server_name acknowledgment in EncryptedExtensions" do
    it "accepts an empty (0-byte) server_name acknowledgment" do
      client, server = run_server_name_ack_handshake(Bytes.empty)
      begin
        raise client if client.is_a?(Exception)
        raise server if server.is_a?(Exception)
        client.closed?.should be_false
        server.should be_nil
      ensure
        client.close if client.is_a?(TLS::Socket::Client) && !client.closed?
      end
    end

    it "refuses a non-empty (1-byte) server_name acknowledgment (decode_error)" do
      client, server = run_server_name_ack_handshake(Bytes[0x00])
      begin
        if client.is_a?(TLS::Error)
          client.message.should eq("a server_name acknowledgement with contents")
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
  end
end
