require "../../spec_helper"

private alias TLS = Beryl::TLS
private alias Messages = Beryl::TLS::Messages
private alias ExtensionCodec = Beryl::TLS::Messages::ExtensionCodec
private alias KeyKind = TestCertificateAuthority::KeyKind

private def expect_tls_error(alert : TLS::AlertDescription, message : Regex, &) : Nil
  error = expect_raises(TLS::Error, message) { yield }
  error.alert_description.should eq(alert)
end

private def plaintext_handshake_record(body : Bytes) : Bytes
  Bytes[22, 3, 3, (body.size >> 8).to_u8, (body.size & 0xFF).to_u8] + body
end

private def encode_raw_client_hello(
  *,
  legacy_version : UInt16 = TLS::ProtocolVersion::TLS_1_2,
  random : Bytes = Bytes.new(32, 0x11_u8),
  session_id : Bytes = Bytes.empty,
  cipher_suites_payload : Bytes = Bytes[0x13, 0x01],
  compression_payload : Bytes = Bytes[0x00],
  extensions_payload : Bytes = Bytes.empty,
) : Bytes
  writer = Messages::MessageWriter.new
  writer.write_u16(legacy_version)
  writer.write_bytes(random)
  writer.write_vector8(session_id)
  writer.write_vector16(cipher_suites_payload)
  writer.write_vector8(compression_payload)
  writer.write_vector16(extensions_payload)
  writer.to_slice
end

private def encode_raw_server_hello(
  *,
  legacy_version : UInt16 = TLS::ProtocolVersion::TLS_1_2,
  random : Bytes = Bytes.new(32, 0x22_u8),
  session_id : Bytes = Bytes.empty,
  cipher_suite : UInt16 = TLS::CipherSuite::TLS_AES_128_GCM_SHA256.value,
  compression : UInt8 = 0_u8,
  extensions_payload : Bytes = Bytes.empty,
) : Bytes
  writer = Messages::MessageWriter.new
  writer.write_u16(legacy_version)
  writer.write_bytes(random)
  writer.write_vector8(session_id)
  writer.write_u16(cipher_suite)
  writer.write_u8(compression)
  writer.write_vector16(extensions_payload)
  writer.to_slice
end

# A minimal TLS 1.3 client against Beryl's server that can vary any ClientHello
# field, answer one HelloRetryRequest, or send a modified second ClientHello.
private class ScriptedClient
  SUITE = TLS::CipherSuite::TLS_AES_128_GCM_SHA256
  HASH  = TLS::HashAlgorithm::SHA256

  property legacy_version : UInt16 = TLS::ProtocolVersion::TLS_1_2
  property legacy_compression_methods : Bytes = Bytes[0]
  property supported_versions_extension : Messages::Extension? = Messages::Extension.new(
    TLS::ExtensionType::SupportedVersions.value,
    ExtensionCodec.encode_client_supported_versions([TLS::ProtocolVersion::TLS_1_3]),
  )
  property list_of_supported_groups : Array(UInt16) = [TLS::NamedGroup::X25519.value]
  property list_of_client_shares : Array(ExtensionCodec::KeyShareEntry)? = nil
  property second_client_hello_mutator : Proc(Messages::ClientHello, Nil)? = nil
  getter? saw_hello_retry_request : Bool = false

  @transcript = TLS::TranscriptHash.new

  def initialize(io : IO)
    @record_layer = TLS::RecordLayer.new(io)
    @randomness = TLS::HandshakeRandomness.new
  end

  def perform : Nil
    key_exchange = TLS::KeyExchange.generate(TLS::NamedGroup::X25519, @randomness)
    shares = @list_of_client_shares || [ExtensionCodec::KeyShareEntry.new(TLS::NamedGroup::X25519.value, key_exchange.public_key_bytes)]

    list_of_extensions = [
      Messages::Extension.new(TLS::ExtensionType::ServerName.value, ExtensionCodec.encode_server_name("localhost")),
      Messages::Extension.new(TLS::ExtensionType::SupportedGroups.value, ExtensionCodec.encode_u16_list(@list_of_supported_groups)),
      Messages::Extension.new(TLS::ExtensionType::SignatureAlgorithms.value,
        ExtensionCodec.encode_u16_list(TLS::CertificateVerifier::LIST_OF_VERIFIED_SIGNATURE_SCHEMES.map(&.value))),
      Messages::Extension.new(TLS::ExtensionType::KeyShare.value, ExtensionCodec.encode_client_key_shares(shares)),
    ]
    if versions = @supported_versions_extension
      list_of_extensions << versions
    end

    client_hello = Messages::ClientHello.new(@randomness.random_bytes(32), Bytes.empty, [SUITE.value], list_of_extensions)
    client_hello.legacy_version = @legacy_version
    client_hello.legacy_compression_methods = @legacy_compression_methods
    first_message = client_hello.encode
    @record_layer.write_handshake(first_message, legacy_record_version: TLS::ProtocolVersion::TLS_1_0)
    @record_layer.flush
    @transcript.add(first_message)

    server_hello_message = @record_layer.read_handshake_message
    server_hello = Messages::ServerHello.decode(Messages.unwrap(server_hello_message)[1])
    if server_hello.hello_retry_request?
      @saw_hello_retry_request = true
      @transcript.replace_with_message_hash(HASH)
      @transcript.add(server_hello_message)

      selected_group_bytes = server_hello.extension(TLS::ExtensionType::KeyShare) || raise "HRR without key_share"
      selected_group = TLS::NamedGroup.from_value(ExtensionCodec.decode_selected_group(selected_group_bytes))
      key_exchange = TLS::KeyExchange.generate(selected_group, @randomness)

      second_extensions = client_hello.list_of_extensions.map do |extension|
        if extension.type? == TLS::ExtensionType::KeyShare
          Messages::Extension.new(TLS::ExtensionType::KeyShare.value, ExtensionCodec.encode_client_key_shares(
            [ExtensionCodec::KeyShareEntry.new(selected_group.value, key_exchange.public_key_bytes)]))
        else
          extension
        end
      end
      second_hello = Messages::ClientHello.new(client_hello.random.dup, client_hello.legacy_session_id.dup,
        client_hello.list_of_cipher_suites.dup, second_extensions)
      second_hello.legacy_version = client_hello.legacy_version
      second_hello.legacy_compression_methods = client_hello.legacy_compression_methods
      if mutator = @second_client_hello_mutator
        mutator.call(second_hello)
      end

      second_message = second_hello.encode
      @record_layer.write_handshake(second_message)
      @record_layer.flush
      @transcript.add(second_message)

      server_hello_message = @record_layer.read_handshake_message
      server_hello = Messages::ServerHello.decode(Messages.unwrap(server_hello_message)[1])
    end

    server_share = ExtensionCodec.decode_server_key_share(server_hello.extension(TLS::ExtensionType::KeyShare) || raise "no key_share")
    @transcript.add(server_hello_message)

    schedule = TLS::KeySchedule.new(HASH)
    schedule.enter_handshake_stage(key_exchange.shared_secret(server_share.key_exchange))
    handshake_digest = @transcript.digest(HASH)
    client_handshake_secret = schedule.client_handshake_traffic_secret(handshake_digest)
    server_handshake_secret = schedule.server_handshake_traffic_secret(handshake_digest)
    @record_layer.read_protection = TLS::RecordProtection.new(SUITE, server_handshake_secret)
    @record_layer.write_protection = TLS::RecordProtection.new(SUITE, client_handshake_secret)

    loop do
      message = @record_layer.read_handshake_message
      handshake_type = Messages.unwrap(message)[0]
      @transcript.add(message)
      break if handshake_type == TLS::HandshakeType::Finished
    end

    finished = Messages::Finished.new(TLS::KeySchedule.finished_verify_data(HASH, client_handshake_secret, @transcript.digest(HASH))).encode
    @record_layer.write_handshake(finished)
    @record_layer.flush
  end
end

# Runs Beryl's server against a configured `ScriptedClient`.
private def run_against_server(server_context : TLS::Context::Server = TlsHarness.server_context, & : ScriptedClient ->) : {TLS::Socket::Server | Exception, ScriptedClient, Exception?}
  client_io, server_io = UNIXSocket.pair
  server_result = Channel(TLS::Socket::Server | Exception).new(1)
  spawn do
    server_result.send(TLS::Socket::Server.new(server_io, server_context, sync_close: true))
  rescue error
    server_io.close
    server_result.send(error)
  end
  client = ScriptedClient.new(client_io)
  yield client
  client_error = begin
    client.perform
    nil
  rescue error
    error
  ensure
    client_io.close
  end
  server = server_result.receive
  {server, client, client_error}
end

# A minimal TLS 1.3 server that lets each spec shape ServerHello and
# HelloRetryRequest messages at every edge.
private class ScriptedServer
  HASH  = TLS::HashAlgorithm::SHA256
  SUITE = TLS::CipherSuite::TLS_AES_128_GCM_SHA256

  property server_hello_mutator : Proc(Messages::ServerHello, Bytes)? = nil
  property list_of_hrr_builders : Array(Proc(Messages::ClientHello, Messages::ServerHello)) = [] of Proc(Messages::ClientHello, Messages::ServerHello)
  getter second_client_hello : Messages::ClientHello? = nil

  @transcript = TLS::TranscriptHash.new

  def initialize(io : IO)
    @record_layer = TLS::RecordLayer.new(io)
    @certified_key = TlsHarness.authority.issue(KeyKind::P256)
    @randomness = TLS::HandshakeRandomness.new
  end

  def perform : Nil
    client_hello_message = @record_layer.read_handshake_message
    client_hello = Messages::ClientHello.decode(Messages.unwrap(client_hello_message)[1])
    @transcript.add(client_hello_message)

    @list_of_hrr_builders.each do |builder|
      hrr_message = builder.call(client_hello).encode
      @record_layer.write_handshake(hrr_message)
      @record_layer.flush
      @transcript.replace_with_message_hash(HASH)
      @transcript.add(hrr_message)

      second_message = @record_layer.read_handshake_message
      client_hello = Messages::ClientHello.decode(Messages.unwrap(second_message)[1])
      @second_client_hello = client_hello
      @transcript.add(second_message)
    end

    list_of_shares = ExtensionCodec.decode_client_key_shares(client_hello.extension(TLS::ExtensionType::KeyShare) || raise "no key_share")
    client_share = list_of_shares.find { |entry| entry.group_value == TLS::NamedGroup::X25519.value } ||
                   list_of_shares.find { |entry| entry.group_value == TLS::NamedGroup::Secp256r1.value } ||
                   raise "no supported share"
    selected_group = TLS::NamedGroup.from_value(client_share.group_value)
    key_exchange = TLS::KeyExchange.generate(selected_group, @randomness)

    server_hello = Messages::ServerHello.new(@randomness.random_bytes(32), client_hello.legacy_session_id, SUITE.value, [
      Messages::Extension.new(TLS::ExtensionType::KeyShare.value,
        ExtensionCodec.encode_server_key_share(ExtensionCodec::KeyShareEntry.new(key_exchange.group.value, key_exchange.public_key_bytes))),
      Messages::Extension.new(TLS::ExtensionType::SupportedVersions.value, ExtensionCodec.encode_selected_version(TLS::ProtocolVersion::TLS_1_3)),
    ])

    server_hello_message = if mutator = @server_hello_mutator
                             mutator.call(server_hello)
                           else
                             server_hello.encode
                           end
    @record_layer.write_handshake(server_hello_message)
    @transcript.add(server_hello_message)

    schedule = TLS::KeySchedule.new(HASH)
    schedule.enter_handshake_stage(key_exchange.shared_secret(client_share.key_exchange))
    handshake_digest = @transcript.digest(HASH)
    client_handshake_secret = schedule.client_handshake_traffic_secret(handshake_digest)
    server_handshake_secret = schedule.server_handshake_traffic_secret(handshake_digest)
    @record_layer.write_protection = TLS::RecordProtection.new(SUITE, server_handshake_secret)
    @record_layer.read_protection = TLS::RecordProtection.new(SUITE, client_handshake_secret)
    @record_layer.is_accepting_plaintext_alerts = true

    write_and_record(Messages::EncryptedExtensions.new([] of Messages::Extension).encode)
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

# Runs Beryl's client against a configured `ScriptedServer`.
private def run_against_client(client_context : TLS::Context::Client = TlsHarness.client_context, & : ScriptedServer ->) : {TLS::Socket::Client | Exception, ScriptedServer, Exception?}
  client_io, server_io = UNIXSocket.pair
  server = ScriptedServer.new(server_io)
  yield server
  server_result = Channel(Exception?).new(1)
  spawn do
    server.perform
    server_result.send(nil)
  rescue error
    server_result.send(error)
  ensure
    server_io.close
  end
  client = begin
    TLS::Socket::Client.new(client_io, client_context, sync_close: true, hostname: "localhost")
  rescue error
    client_io.close
    error
  end
  server_error = server_result.receive
  {client, server, server_error}
end

describe "Beryl::TLS RFC 8446 ClientHello, ServerHello, HelloRetryRequest, and KeyShare limits" do
  context "handshake message length limit (RFC 8446 §4, #94)" do
    it "accepts declared lengths 0 and 65,536, and refuses 65,537 on first or second message (illegal_parameter)" do
      empty_message = Bytes[TLS::HandshakeType::EndOfEarlyData.value, 0, 0, 0]
      layer = TLS::RecordLayer.new(IO::Memory.new(plaintext_handshake_record(empty_message)))
      layer.read_handshake_message.should eq(empty_message)

      largest_body = Bytes.new(65_536) { |index| (index & 0xFF).to_u8 }
      largest_message = Messages.wrap(TLS::HandshakeType::Certificate, largest_body)
      records = IO::Memory.new
      offset = 0
      while offset < largest_message.size
        chunk = largest_message[offset, Math.min(16_384, largest_message.size - offset)]
        records.write(plaintext_handshake_record(chunk))
        offset += chunk.size
      end
      TLS::RecordLayer.new(IO::Memory.new(records.to_slice)).read_handshake_message.should eq(largest_message)

      # Header alone declaring 65,537 bytes (0x010001) is refused immediately.
      over_limit_header = Bytes[TLS::HandshakeType::ClientHello.value, 0x01, 0x00, 0x01]
      expect_tls_error(TLS::AlertDescription::IllegalParameter, /\Aa handshake message of 65537 bytes\z/) do
        TLS::RecordLayer.new(IO::Memory.new(plaintext_handshake_record(over_limit_header))).read_handshake_message
      end

      # Second message in the same record declaring 65,537 bytes is refused on the first read.
      two_messages = empty_message + over_limit_header
      expect_tls_error(TLS::AlertDescription::IllegalParameter, /\Aa handshake message of 65537 bytes\z/) do
        TLS::RecordLayer.new(IO::Memory.new(plaintext_handshake_record(two_messages))).read_handshake_message
      end
    end
  end

  context "extension block uniqueness and length limits (RFC 8446 §4.2, #95)" do
    it "reads empty, distinct, and 65,531-byte extensions, and refuses truncated or duplicate entries" do
      Messages.read_extensions(Messages::MessageReader.new(Bytes[0, 0])).should be_empty

      writer = Messages::MessageWriter.new
      Messages.write_extensions(writer, [Messages::Extension.new(0_u16, Bytes.empty)])
      read_empty = Messages.read_extensions(Messages::MessageReader.new(writer.to_slice))
      read_empty.should eq([Messages::Extension.new(0_u16, Bytes.empty)])

      sixteen = Array(Messages::Extension).new(16) { |index| Messages::Extension.new(index.to_u16, Bytes[index.to_u8]) }
      sixteen_writer = Messages::MessageWriter.new
      Messages.write_extensions(sixteen_writer, sixteen)
      Messages.read_extensions(Messages::MessageReader.new(sixteen_writer.to_slice)).should eq(sixteen)

      # Largest extension_data that fits inside a 2-byte extensions block: 65,535 - 4 = 65,531.
      largest_data = Bytes.new(65_531, 0x5A_u8)
      largest_writer = Messages::MessageWriter.new
      Messages.write_extensions(largest_writer, [Messages::Extension.new(0x1234_u16, largest_data)])
      largest_writer.to_slice.size.should eq(2 + 65_535)
      Messages.read_extensions(Messages::MessageReader.new(largest_writer.to_slice))
        .should eq([Messages::Extension.new(0x1234_u16, largest_data)])

      expect_raises(ArgumentError, /\Aa vector of 65536 bytes in a two-byte length\z/) do
        overflow_writer = Messages::MessageWriter.new
        Messages.write_extensions(overflow_writer, [Messages::Extension.new(0x1234_u16, Bytes.new(65_532, 0x5A_u8))])
      end

      # Declared extension_data length (5) exceeds the remaining 4 bytes in the block.
      truncated_block = Bytes[0x00, 0x08, 0x00, 0x00, 0x00, 0x05, 1, 2, 3, 4]
      expect_tls_error(TLS::AlertDescription::DecodeError, /\Aa structure needs 5 bytes, 4 are left\z/) do
        Messages.read_extensions(Messages::MessageReader.new(truncated_block))
      end

      # Duplicate known type (0) and duplicate unknown type (0x7777).
      [0_u16, 0x7777_u16].each do |type_value|
        dup_writer = Messages::MessageWriter.new
        Messages.write_extensions(dup_writer, [
          Messages::Extension.new(type_value, Bytes.empty),
          Messages::Extension.new(type_value, Bytes.empty),
        ])
        expect_tls_error(TLS::AlertDescription::IllegalParameter, /\Athe extension #{type_value} appears twice\z/) do
          Messages.read_extensions(Messages::MessageReader.new(dup_writer.to_slice))
        end
      end
    end
  end

  context "ClientHello and ServerHello legacy_session_id limits (RFC 8446 §4.1.2, §4.1.3, #96)" do
    it "accepts 0 and 32 bytes and refuses 33 bytes (decode_error) in both ClientHello and ServerHello" do
      [0, 32].each do |length|
        session_id = Bytes.new(length, 0x33_u8)
        Messages::ClientHello.decode(encode_raw_client_hello(session_id: session_id)).legacy_session_id.should eq(session_id)
        Messages::ServerHello.decode(encode_raw_server_hello(session_id: session_id)).legacy_session_id_echo.should eq(session_id)
      end

      too_long = Bytes.new(33, 0x33_u8)
      expect_tls_error(TLS::AlertDescription::DecodeError, /\Aa session id of 33 bytes\z/) do
        Messages::ClientHello.decode(encode_raw_client_hello(session_id: too_long))
      end
      expect_tls_error(TLS::AlertDescription::DecodeError, /\Aa session id of 33 bytes\z/) do
        Messages::ServerHello.decode(encode_raw_server_hello(session_id: too_long))
      end
    end
  end

  context "ClientHello cipher_suites length limits (RFC 8446 §4.1.2, #97)" do
    it "accepts 2 and 65,534 bytes and refuses 0, 1, 3, and 65,535 bytes (decode_error)" do
      one_suite = Messages::ClientHello.decode(encode_raw_client_hello(cipher_suites_payload: Bytes[0x13, 0x01]))
      one_suite.list_of_cipher_suites.should eq([0x1301_u16])

      max_suites_payload = Bytes.new(65_534) { |index| index.even? ? 0x13_u8 : 0x01_u8 }
      max_suites = Messages::ClientHello.decode(encode_raw_client_hello(cipher_suites_payload: max_suites_payload))
      max_suites.list_of_cipher_suites.size.should eq(32_767)

      expect_tls_error(TLS::AlertDescription::DecodeError, /\Aa vector of 0 bytes, below its minimum of 2\z/) do
        Messages::ClientHello.decode(encode_raw_client_hello(cipher_suites_payload: Bytes.empty))
      end
      expect_tls_error(TLS::AlertDescription::DecodeError, /\Aa vector of 1 bytes, below its minimum of 2\z/) do
        Messages::ClientHello.decode(encode_raw_client_hello(cipher_suites_payload: Bytes[0x13]))
      end

      [3, 65_535].each do |odd_length|
        expect_tls_error(TLS::AlertDescription::DecodeError, /\Aan odd-length cipher suite list\z/) do
          Messages::ClientHello.decode(encode_raw_client_hello(cipher_suites_payload: Bytes.new(odd_length, 0x13_u8)))
        end
      end
    end
  end

  context "ClientHello legacy_compression_methods limits (RFC 8446 §4.1.2, #98)" do
    it "accepts [0], refuses an empty list (decode_error), and refuses [0, 1] and [1] (illegal_parameter)" do
      expect_tls_error(TLS::AlertDescription::DecodeError, /\Aa vector of 0 bytes, below its minimum of 1\z/) do
        Messages::ClientHello.decode(encode_raw_client_hello(compression_payload: Bytes.empty))
      end

      server, _, client_error = run_against_server { |client| client.legacy_compression_methods = Bytes[0] }
      begin
        raise server if server.is_a?(Exception)
        raise client_error if client_error
      ensure
        server.close if server.is_a?(TLS::Socket::Server) && !server.closed?
      end

      [Bytes[0, 1], Bytes[1]].each do |bad_methods|
        server, _, client_error = run_against_server { |client| client.legacy_compression_methods = bad_methods }
        begin
          if server.is_a?(TLS::Error)
            server.message.should eq("a TLS 1.3 ClientHello with compression methods other than null")
            server.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
          else
            fail "expected Beryl::TLS::Error, got #{server.inspect}"
          end
          if client_error.is_a?(TLS::PeerAlert)
            client_error.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
          else
            fail "expected Beryl::TLS::PeerAlert, got #{client_error.inspect}"
          end
        ensure
          server.close if server.is_a?(TLS::Socket::Server) && !server.closed?
        end
      end
    end
  end

  context "ClientHello legacy_version limits (RFC 8446 §4.1.2, Appendix D.5, #99)" do
    it "accepts 0x0301, 0x0303, 0x0304, and 0xFFFF and refuses 0x0300 (protocol_version)" do
      [0x0301_u16, 0x0303_u16, 0x0304_u16, 0xFFFF_u16].each do |version|
        server, _, client_error = run_against_server { |client| client.legacy_version = version }
        begin
          raise server if server.is_a?(Exception)
          raise client_error if client_error
        ensure
          server.close if server.is_a?(TLS::Socket::Server) && !server.closed?
        end
      end

      server, _, client_error = run_against_server { |client| client.legacy_version = 0x0300_u16 }
      begin
        if server.is_a?(TLS::Error)
          server.message.should eq("a ClientHello with legacy_version 768")
          server.alert_description.should eq(TLS::AlertDescription::ProtocolVersion)
        else
          fail "expected Beryl::TLS::Error, got #{server.inspect}"
        end
        if client_error.is_a?(TLS::PeerAlert)
          client_error.alert_description.should eq(TLS::AlertDescription::ProtocolVersion)
        else
          fail "expected Beryl::TLS::PeerAlert, got #{client_error.inspect}"
        end
      ensure
        server.close if server.is_a?(TLS::Socket::Server) && !server.closed?
      end
    end
  end

  context "ClientHello supported_versions limits (RFC 8446 §4.2.1, #100)" do
    it "decodes 2 and 254 bytes, refuses 0, 1, and 255 bytes (decode_error), and negotiates TLS 1.3 only" do
      ExtensionCodec.decode_client_supported_versions(Bytes[2, 0x03, 0x04]).should eq([0x0304_u16])

      max_versions = Array(UInt16).new(126, 0x0303_u16) << TLS::ProtocolVersion::TLS_1_3
      encoded_max = ExtensionCodec.encode_client_supported_versions(max_versions)
      encoded_max.size.should eq(1 + 254)
      ExtensionCodec.decode_client_supported_versions(encoded_max).should eq(max_versions)

      expect_tls_error(TLS::AlertDescription::DecodeError, /\Aa vector of 0 bytes, below its minimum of 2\z/) do
        ExtensionCodec.decode_client_supported_versions(Bytes[0])
      end
      expect_tls_error(TLS::AlertDescription::DecodeError, /\Aa vector of 1 bytes, below its minimum of 2\z/) do
        ExtensionCodec.decode_client_supported_versions(Bytes[1, 0x03])
      end
      expect_tls_error(TLS::AlertDescription::DecodeError, /\Aan odd-length version list\z/) do
        ExtensionCodec.decode_client_supported_versions(Bytes[255] + Bytes.new(255, 0x03_u8))
      end

      # Server negotiates TLS 1.3 when 0x0304 is last in a 254-byte (127-entry) list.
      server, _, client_error = run_against_server do |client|
        client.supported_versions_extension = Messages::Extension.new(TLS::ExtensionType::SupportedVersions.value, encoded_max)
      end
      begin
        raise server if server.is_a?(Exception)
        raise client_error if client_error
      ensure
        server.close if server.is_a?(TLS::Socket::Server) && !server.closed?
      end

      # Server refuses a list without 0x0304 and a ClientHello without supported_versions.
      [
        Messages::Extension.new(TLS::ExtensionType::SupportedVersions.value, ExtensionCodec.encode_client_supported_versions([0x0303_u16])),
        nil,
      ].each do |extension|
        server, _, client_error = run_against_server { |client| client.supported_versions_extension = extension }
        begin
          if server.is_a?(TLS::Error)
            server.message.should eq("the client does not offer TLS 1.3")
            server.alert_description.should eq(TLS::AlertDescription::ProtocolVersion)
          else
            fail "expected Beryl::TLS::Error, got #{server.inspect}"
          end
          if client_error.is_a?(TLS::PeerAlert)
            client_error.alert_description.should eq(TLS::AlertDescription::ProtocolVersion)
          else
            fail "expected Beryl::TLS::PeerAlert, got #{client_error.inspect}"
          end
        ensure
          server.close if server.is_a?(TLS::Socket::Server) && !server.closed?
        end
      end
    end
  end

  context "Client ServerHello version, session id, compression, sentinel, and extension checks (#101-#104)" do
    it "enforces selected_version 0x0304 and legacy_version 0x0303 (RFC 8446 §4.1.3, #101)" do
      client, _, server_error = run_against_client { }
      begin
        raise client if client.is_a?(Exception)
        raise server_error if server_error
      ensure
        client.close if client.is_a?(TLS::Socket::Client) && !client.closed?
      end

      # selected_version 0x0303 (one below), 0x0305 (one above), and absent supported_versions.
      [0x0303_u16, 0x0305_u16, nil].each do |selected|
        client, _, server_error = run_against_client do |server|
          server.server_hello_mutator = ->(hello : Messages::ServerHello) : Bytes do
            hello.list_of_extensions.reject! { |ext| ext.type? == TLS::ExtensionType::SupportedVersions }
            if selected
              hello.list_of_extensions << Messages::Extension.new(
                TLS::ExtensionType::SupportedVersions.value,
                ExtensionCodec.encode_selected_version(selected),
              )
            end
            hello.encode
          end
        end
        begin
          if client.is_a?(TLS::Error)
            client.message.should eq("the server did not select TLS 1.3")
            client.alert_description.should eq(TLS::AlertDescription::ProtocolVersion)
          else
            fail "expected Beryl::TLS::Error, got #{client.inspect}"
          end
          if server_error.is_a?(TLS::PeerAlert)
            server_error.alert_description.should eq(TLS::AlertDescription::ProtocolVersion)
          else
            fail "expected Beryl::TLS::PeerAlert, got #{server_error.inspect}"
          end
        ensure
          client.close if client.is_a?(TLS::Socket::Client) && !client.closed?
        end
      end

      # legacy_version 0x0302 (one below) and 0x0304 (one above).
      [0x0302_u16, 0x0304_u16].each do |legacy|
        client, _, server_error = run_against_client do |server|
          server.server_hello_mutator = ->(hello : Messages::ServerHello) : Bytes do
            hello.legacy_version = legacy
            hello.encode
          end
        end
        begin
          if client.is_a?(TLS::Error)
            client.message.should eq("a ServerHello with legacy_version #{legacy}")
            client.alert_description.should eq(TLS::AlertDescription::ProtocolVersion)
          else
            fail "expected Beryl::TLS::Error, got #{client.inspect}"
          end
          if server_error.is_a?(TLS::PeerAlert)
            server_error.alert_description.should eq(TLS::AlertDescription::ProtocolVersion)
          else
            fail "expected Beryl::TLS::PeerAlert, got #{server_error.inspect}"
          end
        ensure
          client.close if client.is_a?(TLS::Socket::Client) && !client.closed?
        end
      end
    end

    it "enforces legacy_session_id_echo and legacy_compression_method == 0 (RFC 8446 §4.1.3, #102)" do
      # 31-byte echo (one below) and 32-byte echo with one byte flipped -> illegal_parameter.
      [
        ->(echo : Bytes) : Bytes { echo[0, 31] },
        ->(echo : Bytes) : Bytes { mutated = echo.dup; mutated[31] ^= 0x01_u8; mutated },
      ].each do |mutate|
        client, _, server_error = run_against_client do |server|
          server.server_hello_mutator = ->(hello : Messages::ServerHello) : Bytes do
            hello.legacy_session_id_echo = mutate.call(hello.legacy_session_id_echo)
            hello.encode
          end
        end
        begin
          if client.is_a?(TLS::Error)
            client.message.should eq("the server did not echo the session id")
            client.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
          else
            fail "expected Beryl::TLS::Error, got #{client.inspect}"
          end
          if server_error.is_a?(TLS::PeerAlert)
            server_error.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
          else
            fail "expected Beryl::TLS::PeerAlert, got #{server_error.inspect}"
          end
        ensure
          client.close if client.is_a?(TLS::Socket::Client) && !client.closed?
        end
      end

      # 33-byte session id echo (one above max 32) -> decode_error.
      client, _, server_error = run_against_client do |server|
        server.server_hello_mutator = ->(hello : Messages::ServerHello) : Bytes do
          hello.legacy_session_id_echo = hello.legacy_session_id_echo + Bytes[0x00]
          hello.encode
        end
      end
      begin
        if client.is_a?(TLS::Error)
          client.message.should eq("a session id of 33 bytes")
          client.alert_description.should eq(TLS::AlertDescription::DecodeError)
        else
          fail "expected Beryl::TLS::Error, got #{client.inspect}"
        end
        if server_error.is_a?(TLS::PeerAlert)
          server_error.alert_description.should eq(TLS::AlertDescription::DecodeError)
        else
          fail "expected Beryl::TLS::PeerAlert, got #{server_error.inspect}"
        end
      ensure
        client.close if client.is_a?(TLS::Socket::Client) && !client.closed?
      end

      # legacy_compression_method == 1 -> illegal_parameter.
      client, _, server_error = run_against_client do |server|
        server.server_hello_mutator = ->(hello : Messages::ServerHello) : Bytes do
          hello.legacy_compression_method = 1_u8
          hello.encode
        end
      end
      begin
        if client.is_a?(TLS::Error)
          client.message.should eq("a ServerHello with compression")
          client.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
        else
          fail "expected Beryl::TLS::Error, got #{client.inspect}"
        end
        if server_error.is_a?(TLS::PeerAlert)
          server_error.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
        else
          fail "expected Beryl::TLS::PeerAlert, got #{server_error.inspect}"
        end
      ensure
        client.close if client.is_a?(TLS::Socket::Client) && !client.closed?
      end
    end

    it "refuses DOWNGRD\\x01 and DOWNGRD\\x00 at bytes 24..31, and accepts near-sentinel randoms (RFC 8446 §4.1.3, #103)" do
      # Valid near-sentinel randoms: DOWNGRD\x02 at bytes 24..31, and DOWNGRD\x01 shifted to bytes 23..30.
      one_off = Bytes.new(32, 0xAA_u8)
      "DOWNGRD\x02".to_slice.copy_to(one_off + 24)
      shifted = Bytes.new(32, 0xAA_u8)
      "DOWNGRD\x01".to_slice.copy_to(shifted + 23)

      [one_off, shifted].each do |valid_random|
        client, _, server_error = run_against_client do |server|
          server.server_hello_mutator = ->(hello : Messages::ServerHello) : Bytes do
            hello.random = valid_random
            hello.encode
          end
        end
        begin
          raise client if client.is_a?(Exception)
          raise server_error if server_error
        ensure
          client.close if client.is_a?(TLS::Socket::Client) && !client.closed?
        end
      end

      # Refused downgrade sentinels: DOWNGRD\x01 and DOWNGRD\x00 at bytes 24..31.
      ["DOWNGRD\x01", "DOWNGRD\x00"].each do |sentinel|
        bad_random = Bytes.new(32, 0xAA_u8)
        sentinel.to_slice.copy_to(bad_random + 24)
        client, _, server_error = run_against_client do |server|
          server.server_hello_mutator = ->(hello : Messages::ServerHello) : Bytes do
            hello.random = bad_random
            hello.encode
          end
        end
        begin
          if client.is_a?(TLS::Error)
            client.message.should eq("a TLS 1.3 ServerHello carries a downgrade sentinel")
            client.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
          else
            fail "expected Beryl::TLS::Error, got #{client.inspect}"
          end
          if server_error.is_a?(TLS::PeerAlert)
            server_error.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
          else
            fail "expected Beryl::TLS::PeerAlert, got #{server_error.inspect}"
          end
        ensure
          client.close if client.is_a?(TLS::Socket::Client) && !client.closed?
        end
      end
    end

    it "enforces allowed and offered extensions in ServerHello and HelloRetryRequest (RFC 8446 §4.1.3, §4.1.4, #104)" do
      # ServerHello carrying cookie (disallowed in ServerHello).
      client, _, server_error = run_against_client do |server|
        server.server_hello_mutator = ->(hello : Messages::ServerHello) : Bytes do
          hello.list_of_extensions << Messages::Extension.new(TLS::ExtensionType::Cookie.value, ExtensionCodec.encode_cookie(Bytes[1]))
          hello.encode
        end
      end
      begin
        if client.is_a?(TLS::Error)
          client.message.should eq("the extension 44 in a ServerHello")
          client.alert_description.should eq(TLS::AlertDescription::UnsupportedExtension)
        else
          fail "expected Beryl::TLS::Error, got #{client.inspect}"
        end
        if server_error.is_a?(TLS::PeerAlert)
          server_error.alert_description.should eq(TLS::AlertDescription::UnsupportedExtension)
        else
          fail "expected Beryl::TLS::PeerAlert, got #{server_error.inspect}"
        end
      ensure
        client.close if client.is_a?(TLS::Socket::Client) && !client.closed?
      end

      # HelloRetryRequest carrying pre_shared_key (disallowed in HelloRetryRequest).
      client, _, server_error = run_against_client do |server|
        server.list_of_hrr_builders << ->(hello : Messages::ClientHello) : Messages::ServerHello do
          Messages::ServerHello.new(Messages::HELLO_RETRY_REQUEST_RANDOM, hello.legacy_session_id,
            TLS::CipherSuite::TLS_AES_128_GCM_SHA256.value, [
            Messages::Extension.new(TLS::ExtensionType::SupportedVersions.value, ExtensionCodec.encode_selected_version(TLS::ProtocolVersion::TLS_1_3)),
            Messages::Extension.new(TLS::ExtensionType::PreSharedKey.value, Bytes[0, 0]),
          ])
        end
      end
      begin
        if client.is_a?(TLS::Error)
          client.message.should eq("the extension 41 in a HelloRetryRequest")
          client.alert_description.should eq(TLS::AlertDescription::UnsupportedExtension)
        else
          fail "expected Beryl::TLS::Error, got #{client.inspect}"
        end
        if server_error.is_a?(TLS::PeerAlert)
          server_error.alert_description.should eq(TLS::AlertDescription::UnsupportedExtension)
        else
          fail "expected Beryl::TLS::PeerAlert, got #{server_error.inspect}"
        end
      ensure
        client.close if client.is_a?(TLS::Socket::Client) && !client.closed?
      end

      # ServerHello carrying pre_shared_key when client offered no PSK.
      client, _, server_error = run_against_client do |server|
        server.server_hello_mutator = ->(hello : Messages::ServerHello) : Bytes do
          hello.list_of_extensions << Messages::Extension.new(TLS::ExtensionType::PreSharedKey.value, Bytes[0, 0])
          hello.encode
        end
      end
      begin
        if client.is_a?(TLS::Error)
          client.message.should eq("the server sent PreSharedKey, which the client did not offer")
          client.alert_description.should eq(TLS::AlertDescription::UnsupportedExtension)
        else
          fail "expected Beryl::TLS::Error, got #{client.inspect}"
        end
        if server_error.is_a?(TLS::PeerAlert)
          server_error.alert_description.should eq(TLS::AlertDescription::UnsupportedExtension)
        else
          fail "expected Beryl::TLS::PeerAlert, got #{server_error.inspect}"
        end
      ensure
        client.close if client.is_a?(TLS::Socket::Client) && !client.closed?
      end
    end
  end

  context "Client HelloRetryRequest count and change checks (RFC 8446 §4.1.4, #105)" do
    it "answers one cookie-only HelloRetryRequest, refuses one that changes nothing (illegal_parameter), and refuses a second (unexpected_message)" do
      cookie = Bytes[0xCA, 0xFE]
      client, server, server_error = run_against_client do |scripted_server|
        scripted_server.list_of_hrr_builders << ->(hello : Messages::ClientHello) : Messages::ServerHello do
          Messages::ServerHello.new(Messages::HELLO_RETRY_REQUEST_RANDOM, hello.legacy_session_id,
            TLS::CipherSuite::TLS_AES_128_GCM_SHA256.value, [
            Messages::Extension.new(TLS::ExtensionType::SupportedVersions.value, ExtensionCodec.encode_selected_version(TLS::ProtocolVersion::TLS_1_3)),
            Messages::Extension.new(TLS::ExtensionType::Cookie.value, ExtensionCodec.encode_cookie(cookie)),
          ])
        end
      end
      begin
        raise client if client.is_a?(Exception)
        raise server_error if server_error
        second = server.second_client_hello.should_not be_nil
        cookie_ext = second.extension(TLS::ExtensionType::Cookie).should_not be_nil
        ExtensionCodec.decode_cookie(cookie_ext).should eq(cookie)
      ensure
        client.close if client.is_a?(TLS::Socket::Client) && !client.closed?
      end

      # HelloRetryRequest with neither key_share nor cookie -> illegal_parameter.
      client, _, server_error = run_against_client do |scripted_server|
        scripted_server.list_of_hrr_builders << ->(hello : Messages::ClientHello) : Messages::ServerHello do
          Messages::ServerHello.new(Messages::HELLO_RETRY_REQUEST_RANDOM, hello.legacy_session_id,
            TLS::CipherSuite::TLS_AES_128_GCM_SHA256.value, [
            Messages::Extension.new(TLS::ExtensionType::SupportedVersions.value, ExtensionCodec.encode_selected_version(TLS::ProtocolVersion::TLS_1_3)),
          ])
        end
      end
      begin
        if client.is_a?(TLS::Error)
          client.message.should eq("a HelloRetryRequest that would not change the ClientHello")
          client.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
        else
          fail "expected Beryl::TLS::Error, got #{client.inspect}"
        end
        if server_error.is_a?(TLS::PeerAlert)
          server_error.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
        else
          fail "expected Beryl::TLS::PeerAlert, got #{server_error.inspect}"
        end
      ensure
        client.close if client.is_a?(TLS::Socket::Client) && !client.closed?
      end

      # Two HelloRetryRequests -> unexpected_message.
      client, _, server_error = run_against_client do |scripted_server|
        2.times do
          scripted_server.list_of_hrr_builders << ->(hello : Messages::ClientHello) : Messages::ServerHello do
            Messages::ServerHello.new(Messages::HELLO_RETRY_REQUEST_RANDOM, hello.legacy_session_id,
              TLS::CipherSuite::TLS_AES_128_GCM_SHA256.value, [
              Messages::Extension.new(TLS::ExtensionType::SupportedVersions.value, ExtensionCodec.encode_selected_version(TLS::ProtocolVersion::TLS_1_3)),
              Messages::Extension.new(TLS::ExtensionType::Cookie.value, ExtensionCodec.encode_cookie(Bytes[0x01])),
            ])
          end
        end
      end
      begin
        if client.is_a?(TLS::Error)
          client.message.should eq("a second HelloRetryRequest")
          client.alert_description.should eq(TLS::AlertDescription::UnexpectedMessage)
        else
          fail "expected Beryl::TLS::Error, got #{client.inspect}"
        end
        if server_error.is_a?(TLS::PeerAlert)
          server_error.alert_description.should eq(TLS::AlertDescription::UnexpectedMessage)
        else
          fail "expected Beryl::TLS::PeerAlert, got #{server_error.inspect}"
        end
      ensure
        client.close if client.is_a?(TLS::Socket::Client) && !client.closed?
      end
    end
  end

  context "Server second ClientHello checks after HelloRetryRequest (RFC 8446 §4.1.2, #106)" do
    it "accepts 1 share for the selected group and refuses 0 shares, 2 shares, early_data, unsolicited cookie, and changed random (illegal_parameter)" do
      hrr_server_context = -> : TLS::Context::Server do
        ctx = TlsHarness.server_context
        ctx.list_of_groups = [TLS::NamedGroup::Secp256r1]
        ctx
      end

      # Valid: first ClientHello offers [X25519, Secp256r1] with X25519 share; second carries 1 Secp256r1 share.
      server, client, client_error = run_against_server(hrr_server_context.call) do |scripted_client|
        scripted_client.list_of_supported_groups = [TLS::NamedGroup::X25519.value, TLS::NamedGroup::Secp256r1.value]
      end
      begin
        raise server if server.is_a?(Exception)
        raise client_error if client_error
        client.saw_hello_retry_request?.should be_true
      ensure
        server.close if server.is_a?(TLS::Socket::Server) && !server.closed?
      end

      cases = [
        {
          "0 shares",
          /\Athe second ClientHello must carry one share, for Secp256r1\z/,
          ->(second : Messages::ClientHello) : Nil do
            second.list_of_extensions.map! do |ext|
              ext.type? == TLS::ExtensionType::KeyShare ? Messages::Extension.new(ext.type_value, ExtensionCodec.encode_client_key_shares([] of ExtensionCodec::KeyShareEntry)) : ext
            end
          end,
        },
        {
          "2 shares",
          /\Athe second ClientHello must carry one share, for Secp256r1\z/,
          ->(second : Messages::ClientHello) : Nil do
            extra = ExtensionCodec::KeyShareEntry.new(TLS::NamedGroup::X25519.value, Bytes.new(32, 7_u8))
            second.list_of_extensions.map! do |ext|
              if ext.type? == TLS::ExtensionType::KeyShare
                existing = ExtensionCodec.decode_client_key_shares(ext.contents)
                Messages::Extension.new(ext.type_value, ExtensionCodec.encode_client_key_shares([extra] + existing))
              else
                ext
              end
            end
          end,
        },
        {
          "early_data added",
          /\Aearly_data in the second ClientHello\z/,
          ->(second : Messages::ClientHello) : Nil do
            second.list_of_extensions << Messages::Extension.new(TLS::ExtensionType::EarlyData.value, Bytes.empty)
          end,
        },
        {
          "unsolicited cookie",
          /\Aa cookie the server did not send\z/,
          ->(second : Messages::ClientHello) : Nil do
            second.list_of_extensions << Messages::Extension.new(TLS::ExtensionType::Cookie.value, ExtensionCodec.encode_cookie(Bytes[1]))
          end,
        },
        {
          "random changed by one byte",
          /\Athe second ClientHello changes more than the HelloRetryRequest allows\z/,
          ->(second : Messages::ClientHello) : Nil do
            second.random[0] ^= 0x01_u8
          end,
        },
      ]

      cases.each do |_label, expected_message, mutator|
        server, _, client_error = run_against_server(hrr_server_context.call) do |scripted_client|
          scripted_client.list_of_supported_groups = [TLS::NamedGroup::X25519.value, TLS::NamedGroup::Secp256r1.value]
          scripted_client.second_client_hello_mutator = mutator
        end
        begin
          if server.is_a?(TLS::Error)
            server.message.should match(expected_message)
            server.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
          else
            fail "expected Beryl::TLS::Error, got #{server.inspect}"
          end
          if client_error.is_a?(TLS::PeerAlert)
            client_error.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
          else
            fail "expected Beryl::TLS::PeerAlert, got #{client_error.inspect}"
          end
        ensure
          server.close if server.is_a?(TLS::Socket::Server) && !server.closed?
        end
      end
    end
  end

  context "ClientHello key_share entry and group rules (RFC 8446 §4.2.8, #107)" do
    it "handles 0-byte client_shares via HelloRetryRequest, enforces the 65,535-byte client_shares codec bound, refuses 0-byte key_exchange (decode_error), and refuses duplicate or unlisted groups (illegal_parameter)" do
      ExtensionCodec.decode_client_key_shares(Bytes[0, 0]).should be_empty

      # Largest valid standalone client_shares vector: 4-byte entry header + 65,531-byte key_exchange = 65,535 bytes.
      # (Inside an enclosing TLS extension_data<0..2^16-1>, the 2-byte client_shares length prefix leaves 65,533 bytes,
      # or 65,529 bytes for a single key_exchange.)
      largest_exchange = Bytes.new(65_531) { |index| (index & 0xFF).to_u8 }
      largest_encoded = ExtensionCodec.encode_client_key_shares([
        ExtensionCodec::KeyShareEntry.new(TLS::NamedGroup::X25519.value, largest_exchange),
      ])
      largest_encoded.size.should eq(2 + 65_535)
      decoded_largest = ExtensionCodec.decode_client_key_shares(largest_encoded)
      decoded_largest.size.should eq(1)
      decoded_largest[0].group_value.should eq(TLS::NamedGroup::X25519.value)
      decoded_largest[0].key_exchange.should eq(largest_exchange)

      # One byte above largest: 65,532-byte key_exchange -> 65,536-byte client_shares vector -> ArgumentError.
      overflow_error = expect_raises(ArgumentError) do
        ExtensionCodec.encode_client_key_shares([
          ExtensionCodec::KeyShareEntry.new(TLS::NamedGroup::X25519.value, Bytes.new(65_532, 0xAA_u8)),
        ])
      end
      overflow_error.message.should eq("a vector of 65536 bytes in a two-byte length")

      # 0-byte key_exchange inside an entry -> decode_error.
      empty_exchange = Bytes[0, 4, 0x00, 0x1D, 0, 0]
      expect_tls_error(TLS::AlertDescription::DecodeError, /\Aa vector of 0 bytes, below its minimum of 1\z/) do
        ExtensionCodec.decode_client_key_shares(empty_exchange)
      end

      # Two shares for the same group -> illegal_parameter.
      dup_entries = ExtensionCodec.encode_client_key_shares([
        ExtensionCodec::KeyShareEntry.new(TLS::NamedGroup::X25519.value, Bytes.new(32, 1_u8)),
        ExtensionCodec::KeyShareEntry.new(TLS::NamedGroup::X25519.value, Bytes.new(32, 2_u8)),
      ])
      expect_tls_error(TLS::AlertDescription::IllegalParameter, /\Atwo key shares for group 29\z/) do
        ExtensionCodec.decode_client_key_shares(dup_entries)
      end

      # 0-byte client_shares triggers a HelloRetryRequest and completes.
      server, client, client_error = run_against_server do |scripted_client|
        scripted_client.list_of_client_shares = [] of ExtensionCodec::KeyShareEntry
      end
      begin
        raise server if server.is_a?(Exception)
        raise client_error if client_error
        client.saw_hello_retry_request?.should be_true
      ensure
        server.close if server.is_a?(TLS::Socket::Server) && !server.closed?
      end

      # Share for a group missing from supported_groups -> illegal_parameter.
      server, _, client_error = run_against_server do |scripted_client|
        scripted_client.list_of_supported_groups = [TLS::NamedGroup::Secp256r1.value]
        scripted_client.list_of_client_shares = [
          ExtensionCodec::KeyShareEntry.new(TLS::NamedGroup::X25519.value, Bytes.new(32, 3_u8)),
        ]
      end
      begin
        if server.is_a?(TLS::Error)
          server.message.should eq("a key share for group 29, which supported_groups does not list")
          server.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
        else
          fail "expected Beryl::TLS::Error, got #{server.inspect}"
        end
        if client_error.is_a?(TLS::PeerAlert)
          client_error.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
        else
          fail "expected Beryl::TLS::PeerAlert, got #{client_error.inspect}"
        end
      ensure
        server.close if server.is_a?(TLS::Socket::Server) && !server.closed?
      end
    end
  end

  context "X25519 key share limits (RFC 8446 §4.2.8.2, RFC 7748 §6.1, #108)" do
    it "accepts a 32-byte share and refuses 31-byte, 33-byte, and small-order shares (illegal_parameter)" do
      randomness = TLS::HandshakeRandomness.new
      first = TLS::X25519Exchange.new(randomness.generate_x25519_key)
      second = TLS::X25519Exchange.new(randomness.generate_x25519_key)

      first.public_key_bytes.size.should eq(32)
      first.shared_secret(second.public_key_bytes).should eq(second.shared_secret(first.public_key_bytes))

      expect_tls_error(TLS::AlertDescription::IllegalParameter, /\Aan X25519 share of 31 bytes\z/) do
        first.shared_secret(second.public_key_bytes[0, 31])
      end
      expect_tls_error(TLS::AlertDescription::IllegalParameter, /\Aan X25519 share of 33 bytes\z/) do
        first.shared_secret(second.public_key_bytes + Bytes[0])
      end
      expect_tls_error(TLS::AlertDescription::IllegalParameter, /\Aan X25519 share of small order\z/) do
        first.shared_secret(Bytes.new(32, 0_u8))
      end

      # Also assert end-to-end on the server for 31-byte, 33-byte, and all-zero shares.
      [
        {Bytes.new(31, 1_u8), /\Aan X25519 share of 31 bytes\z/},
        {Bytes.new(33, 1_u8), /\Aan X25519 share of 33 bytes\z/},
        {Bytes.new(32, 0_u8), /\Aan X25519 share of small order\z/},
      ].each do |bad_share, expected_message|
        server, _, client_error = run_against_server do |scripted_client|
          scripted_client.list_of_client_shares = [
            ExtensionCodec::KeyShareEntry.new(TLS::NamedGroup::X25519.value, bad_share),
          ]
        end
        begin
          if server.is_a?(TLS::Error)
            server.message.should match(expected_message)
            server.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
          else
            fail "expected Beryl::TLS::Error, got #{server.inspect}"
          end
          if client_error.is_a?(TLS::PeerAlert)
            client_error.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
          else
            fail "expected Beryl::TLS::PeerAlert, got #{client_error.inspect}"
          end
        ensure
          server.close if server.is_a?(TLS::Socket::Server) && !server.closed?
        end
      end
    end
  end
end
