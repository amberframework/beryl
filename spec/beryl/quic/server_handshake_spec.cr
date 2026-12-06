require "../../spec_helper"

private alias Level = Beryl::QUIC::EncryptionLevel
private alias Codec = Beryl::TLS::Messages::ExtensionCodec
private alias AlertDescription = Beryl::TLS::AlertDescription

private CLIENT_TRANSPORT_PARAMETERS = "0408ffffffffffffffff05048000ffff".hexbytes
private SERVER_TRANSPORT_PARAMETERS = "0f088394c8f03e5157080e0104".hexbytes

# A QUIC client built in the spec from Beryl's message codecs, key exchange
# and key schedule: it writes a ClientHello, reads the server's flights and
# answers with its Finished.
private class QuicSpecClient
  getter cipher_suite : Beryl::TLS::CipherSuite? = nil
  getter client_handshake_secret = Bytes.empty
  getter server_handshake_secret = Bytes.empty
  getter client_application_secret = Bytes.empty
  getter server_application_secret = Bytes.empty
  getter list_of_encrypted_extensions = [] of Beryl::TLS::Messages::Extension
  getter? has_received_hello_retry_request = false

  property list_of_cipher_suites : Array(Beryl::TLS::CipherSuite) = [Beryl::TLS::CipherSuite::TLS_AES_128_GCM_SHA256]
  property list_of_supported_groups : Array(Beryl::TLS::NamedGroup) = [Beryl::TLS::NamedGroup::X25519]
  property list_of_key_share_groups : Array(Beryl::TLS::NamedGroup) = [Beryl::TLS::NamedGroup::X25519]
  property list_of_alpn_protocols : Array(String)? = ["h3"]
  property transport_parameters : Bytes? = CLIENT_TRANSPORT_PARAMETERS
  property legacy_session_id : Bytes = Bytes.empty
  property list_of_extra_extensions = [] of Beryl::TLS::Messages::Extension

  @random : Bytes = Random::Secure.random_bytes(32)
  @transcript = Beryl::TLS::TranscriptHash.new
  @key_exchanges = {} of Beryl::TLS::NamedGroup => Beryl::TLS::KeyExchange
  @first_client_hello : Bytes? = nil

  def client_hello : Bytes
    randomness = Beryl::TLS::HandshakeRandomness.new
    list_of_shares = list_of_key_share_groups.map do |group|
      exchange = @key_exchanges[group] ||= Beryl::TLS::KeyExchange.generate(group, randomness)
      Codec::KeyShareEntry.new(group.value, exchange.public_key_bytes)
    end
    list_of_extensions = [
      Beryl::TLS::Messages::Extension.new(Beryl::TLS::ExtensionType::ServerName.value, Codec.encode_server_name("localhost")),
      Beryl::TLS::Messages::Extension.new(Beryl::TLS::ExtensionType::SupportedGroups.value, Codec.encode_u16_list(list_of_supported_groups.map(&.value))),
      Beryl::TLS::Messages::Extension.new(Beryl::TLS::ExtensionType::SignatureAlgorithms.value,
        Codec.encode_u16_list([Beryl::TLS::SignatureScheme::EcdsaSecp256r1Sha256.value, Beryl::TLS::SignatureScheme::RsaPssRsaeSha256.value])),
      Beryl::TLS::Messages::Extension.new(Beryl::TLS::ExtensionType::KeyShare.value, Codec.encode_client_key_shares(list_of_shares)),
      Beryl::TLS::Messages::Extension.new(Beryl::TLS::ExtensionType::SupportedVersions.value, Codec.encode_client_supported_versions([Beryl::TLS::ProtocolVersion::TLS_1_3])),
    ]
    if protocols = list_of_alpn_protocols
      list_of_extensions << Beryl::TLS::Messages::Extension.new(Beryl::TLS::ExtensionType::ApplicationLayerProtocolNegotiation.value, Codec.encode_protocol_names(protocols))
    end
    if parameters = transport_parameters
      list_of_extensions << Beryl::TLS::Messages::Extension.new(Beryl::TLS::ExtensionType::QuicTransportParameters.value, parameters)
    end
    list_of_extensions.concat(list_of_extra_extensions)
    message = Beryl::TLS::Messages::ClientHello.new(@random, legacy_session_id, list_of_cipher_suites.map(&.value), list_of_extensions).encode
    @first_client_hello ||= message
    message
  end

  # Reads the server's Initial bytes. Returns the second ClientHello when
  # they hold a HelloRetryRequest, nil when they hold the ServerHello.
  def receive_initial(bytes : Bytes) : Bytes?
    list_of_messages = split_messages(bytes)
    list_of_messages.size.should eq(1)
    message = list_of_messages.first
    server_hello = Beryl::TLS::Messages::ServerHello.decode(Beryl::TLS::Messages.unwrap(message)[1])
    server_hello.legacy_session_id_echo.should eq(legacy_session_id)
    suite = Beryl::TLS::CipherSuite.new(server_hello.cipher_suite)
    hash = suite.hash_algorithm
    if server_hello.hello_retry_request?
      @has_received_hello_retry_request = true
      group_value = Codec.decode_selected_group(server_hello.extension(Beryl::TLS::ExtensionType::KeyShare) || raise "no key_share")
      first_client_hello = @first_client_hello || raise "no first ClientHello"
      @transcript.add(first_client_hello)
      @transcript.replace_with_message_hash(hash)
      @transcript.add(message)
      self.list_of_key_share_groups = [Beryl::TLS::NamedGroup.new(group_value)]
      second_client_hello = client_hello
      @transcript.add(second_client_hello)
      return second_client_hello
    end

    @transcript.add(@first_client_hello || raise "no ClientHello") unless has_received_hello_retry_request?
    @transcript.add(message)
    @cipher_suite = suite
    entry = Codec.decode_server_key_share(server_hello.extension(Beryl::TLS::ExtensionType::KeyShare) || raise "no key_share")
    exchange = @key_exchanges[Beryl::TLS::NamedGroup.new(entry.group_value)]
    schedule = Beryl::TLS::KeySchedule.new(hash)
    schedule.enter_handshake_stage(exchange.shared_secret(entry.key_exchange))
    digest = @transcript.digest(hash)
    @client_handshake_secret = schedule.client_handshake_traffic_secret(digest)
    @server_handshake_secret = schedule.server_handshake_traffic_secret(digest)
    @schedule = schedule
    nil
  end

  # Reads the server's Handshake flight and returns the client's Finished.
  def receive_handshake(bytes : Bytes) : Bytes
    suite = cipher_suite || raise "no ServerHello"
    hash = suite.hash_algorithm
    list_of_messages = split_messages(bytes)
    list_of_messages.map { |message| Beryl::TLS::Messages.unwrap(message)[0] }.should eq([
      Beryl::TLS::HandshakeType::EncryptedExtensions, Beryl::TLS::HandshakeType::Certificate,
      Beryl::TLS::HandshakeType::CertificateVerify, Beryl::TLS::HandshakeType::Finished,
    ])
    @list_of_encrypted_extensions = Beryl::TLS::Messages::EncryptedExtensions.decode(Beryl::TLS::Messages.unwrap(list_of_messages[0])[1]).list_of_extensions
    list_of_messages[0, 3].each { |message| @transcript.add(message) }
    finished = Beryl::TLS::Messages::Finished.decode(Beryl::TLS::Messages.unwrap(list_of_messages[3])[1], hash.bytesize)
    Beryl::TLS::KeySchedule.finished_matches?(hash, server_handshake_secret, @transcript.digest(hash), finished.verify_data).should be_true
    @transcript.add(list_of_messages[3])
    schedule = @schedule || raise "no schedule"
    schedule.enter_master_stage
    digest = @transcript.digest(hash)
    @client_application_secret = schedule.client_application_traffic_secret(digest)
    @server_application_secret = schedule.server_application_traffic_secret(digest)
    Beryl::TLS::Messages::Finished.new(Beryl::TLS::KeySchedule.finished_verify_data(hash, client_handshake_secret, digest)).encode
  end

  @schedule : Beryl::TLS::KeySchedule? = nil

  private def split_messages(bytes : Bytes) : Array(Bytes)
    list_of_messages = [] of Bytes
    offset = 0
    while offset < bytes.size
      length = (bytes[offset + 1].to_i << 16) | (bytes[offset + 2].to_i << 8) | bytes[offset + 3].to_i
      list_of_messages << bytes[offset, 4 + length]
      offset += 4 + length
    end
    list_of_messages
  end
end

private def quic_server_context : Beryl::TLS::Context::Server
  context = TlsHarness.server_context
  context.list_of_alpn_protocols = ["h3"]
  context
end

# Runs a whole handshake between *client* and a server on *context*, and
# returns the server's handshake and the keys it installed.
private def run_handshake(client : QuicSpecClient, context : Beryl::TLS::Context::Server = quic_server_context) : {Beryl::QUIC::ServerHandshake, Array(Beryl::QUIC::InstalledKeys)}
  handshake = Beryl::QUIC::ServerHandshake.new(context, SERVER_TRANSPORT_PARAMETERS)
  handshake.receive_crypto_data(Level::Initial, client.client_hello)
  if second_client_hello = client.receive_initial(handshake.take_crypto_data_to_send(Level::Initial))
    handshake.take_list_of_installed_keys.should be_empty
    handshake.receive_crypto_data(Level::Initial, second_client_hello)
    client.receive_initial(handshake.take_crypto_data_to_send(Level::Initial)).should be_nil
  end
  client_finished = client.receive_handshake(handshake.take_crypto_data_to_send(Level::Handshake))
  list_of_keys = handshake.take_list_of_installed_keys
  handshake.complete?.should be_false
  handshake.receive_crypto_data(Level::Handshake, client_finished)
  {handshake, list_of_keys}
end

# Feeds the first ClientHello of *client* to a new handshake and returns the
# error it raised.
private def handshake_error_for(client : QuicSpecClient, context : Beryl::TLS::Context::Server = quic_server_context) : Beryl::QUIC::HandshakeError
  handshake = Beryl::QUIC::ServerHandshake.new(context, SERVER_TRANSPORT_PARAMETERS)
  expect_raises(Beryl::QUIC::HandshakeError) { handshake.receive_crypto_data(Level::Initial, client.client_hello) }
end

describe Beryl::QUIC::ServerHandshake do
  describe "a full handshake" do
    [Beryl::TLS::CipherSuite::TLS_AES_128_GCM_SHA256, Beryl::TLS::CipherSuite::TLS_AES_256_GCM_SHA384,
     Beryl::TLS::CipherSuite::TLS_CHACHA20_POLY1305_SHA256].each do |suite|
      it "completes on #{suite} and installs keys that interoperate with the client's" do
        client = QuicSpecClient.new
        client.list_of_cipher_suites = [suite]
        handshake, list_of_keys = run_handshake(client)

        handshake.complete?.should be_true
        handshake.alpn_protocol.should eq("h3")
        handshake.server_name.should eq("localhost")
        handshake.peer_transport_parameters.should eq(CLIENT_TRANSPORT_PARAMETERS)
        client.cipher_suite.should eq(suite)
        client.has_received_hello_retry_request?.should be_false
        client.list_of_encrypted_extensions.find { |extension| extension.type_value == 0x39 }.try(&.contents).should eq(SERVER_TRANSPORT_PARAMETERS)
        client.list_of_encrypted_extensions.find { |extension| extension.type_value == 16 }.try(&.contents).should eq(Codec.encode_protocol_names(["h3"]))
        handshake.take_crypto_data_to_send(Level::Initial).should be_empty
        handshake.take_crypto_data_to_send(Level::Handshake).should be_empty
        handshake.take_crypto_data_to_send(Level::Application).should be_empty
        handshake.take_list_of_installed_keys.should be_empty

        list_of_keys.map(&.level).should eq([Level::Handshake, Level::Application])
        handshake_keys, application_keys = list_of_keys
        header = "e1".hexbytes
        {
          {handshake_keys, client.client_handshake_secret, client.server_handshake_secret},
          {application_keys, client.client_application_secret, client.server_application_secret},
        }.each do |keys, client_secret, server_secret|
          keys.write_protection.cipher_suite.should eq(suite)
          client_write = Beryl::QUIC::PacketProtection.new(suite, client_secret)
          client_read = Beryl::QUIC::PacketProtection.new(suite, server_secret)
          client_read.open(5_u64, header, keys.write_protection.seal(5_u64, header, "from the server".to_slice)).should eq("from the server".to_slice)
          keys.read_protection.open(6_u64, header, client_write.seal(6_u64, header, "from the client".to_slice)).should eq("from the client".to_slice)
        end
      end
    end

    it "takes a ClientHello delivered one byte at a time" do
      client = QuicSpecClient.new
      handshake = Beryl::QUIC::ServerHandshake.new(quic_server_context, SERVER_TRANSPORT_PARAMETERS)
      client_hello = client.client_hello
      client_hello.each_with_index do |byte, index|
        handshake.take_crypto_data_to_send(Level::Initial).should be_empty
        handshake.receive_crypto_data(Level::Initial, Bytes[byte])
        handshake.take_list_of_installed_keys.should be_empty unless index == client_hello.size - 1
      end
      client.receive_initial(handshake.take_crypto_data_to_send(Level::Initial)).should be_nil
      client_finished = client.receive_handshake(handshake.take_crypto_data_to_send(Level::Handshake))
      handshake.take_list_of_installed_keys.size.should eq(2)
      client_finished[0, 3].each { |byte| handshake.receive_crypto_data(Level::Handshake, Bytes[byte]) }
      handshake.complete?.should be_false
      handshake.receive_crypto_data(Level::Handshake, client_finished[3..])
      handshake.complete?.should be_true
    end

    it "sends one HelloRetryRequest when the client offers no share for a group the server accepts" do
      client = QuicSpecClient.new
      client.list_of_supported_groups = [Beryl::TLS::NamedGroup::Secp256r1]
      client.list_of_key_share_groups = [] of Beryl::TLS::NamedGroup
      handshake, list_of_keys = run_handshake(client)
      client.has_received_hello_retry_request?.should be_true
      handshake.complete?.should be_true
      list_of_keys.map(&.level).should eq([Level::Handshake, Level::Application])
    end

    it "refuses a second ClientHello that still offers no share for the group asked for" do
      client = QuicSpecClient.new
      client.list_of_key_share_groups = [] of Beryl::TLS::NamedGroup
      handshake = Beryl::QUIC::ServerHandshake.new(quic_server_context, SERVER_TRANSPORT_PARAMETERS)
      first_client_hello = client.client_hello
      handshake.receive_crypto_data(Level::Initial, first_client_hello)
      handshake.take_crypto_data_to_send(Level::Initial).should_not be_empty
      error = expect_raises(Beryl::QUIC::HandshakeError) { handshake.receive_crypto_data(Level::Initial, first_client_hello) }
      error.alert_description.should eq(AlertDescription::IllegalParameter)
    end
  end

  describe "the QUIC rules of RFC 9001 §8" do
    it "refuses a client that offers no ALPN protocol with no_application_protocol (0x0178)" do
      client = QuicSpecClient.new
      client.list_of_alpn_protocols = nil
      error = handshake_error_for(client)
      error.alert_description.should eq(AlertDescription::NoApplicationProtocol)
      error.transport_error_code.should eq(0x0178_u64)
    end

    it "refuses a client whose ALPN protocols the server does not speak" do
      client = QuicSpecClient.new
      client.list_of_alpn_protocols = ["h2"]
      handshake_error_for(client).transport_error_code.should eq(0x0178_u64)
    end

    it "refuses a ClientHello without quic_transport_parameters with missing_extension (0x016d)" do
      client = QuicSpecClient.new
      client.transport_parameters = nil
      error = handshake_error_for(client)
      error.alert_description.should eq(AlertDescription::MissingExtension)
      error.transport_error_code.should eq(0x016d_u64)
    end

    it "treats a non-empty legacy_session_id as a PROTOCOL_VIOLATION (§8.4)" do
      client = QuicSpecClient.new
      client.legacy_session_id = Bytes.new(32, 1_u8)
      handshake_error_for(client).transport_error_code.should eq(Beryl::QUIC::HandshakeError::PROTOCOL_VIOLATION)
    end

    it "refuses an extension that appears twice, as the TLS server does" do
      client = QuicSpecClient.new
      client.list_of_extra_extensions = [Beryl::TLS::Messages::Extension.new(Beryl::TLS::ExtensionType::QuicTransportParameters.value, Bytes[1, 2])]
      handshake_error_for(client).alert_description.should eq(AlertDescription::IllegalParameter)
    end

    it "accepts no early data: early_data in the ClientHello gets no answer" do
      client = QuicSpecClient.new
      client.list_of_extra_extensions = [Beryl::TLS::Messages::Extension.new(Beryl::TLS::ExtensionType::EarlyData.value, Bytes.empty)]
      handshake, _ = run_handshake(client)
      handshake.complete?.should be_true
      client.list_of_encrypted_extensions.any? { |extension| extension.type_value == Beryl::TLS::ExtensionType::EarlyData.value }.should be_false
    end

    it "treats a TLS KeyUpdate message as a connection error with unexpected_message (§6)" do
      handshake, _ = run_handshake(QuicSpecClient.new)
      key_update = Beryl::TLS::Messages::KeyUpdate.new(Beryl::TLS::KeyUpdateRequest::UpdateNotRequested).encode
      error = expect_raises(Beryl::QUIC::HandshakeError) { handshake.receive_crypto_data(Level::Application, key_update) }
      error.alert_description.should eq(AlertDescription::UnexpectedMessage)
      error.transport_error_code.should eq(0x010a_u64)
    end
  end

  describe "failures" do
    it "refuses a client Finished that does not verify, and stays failed" do
      client = QuicSpecClient.new
      handshake = Beryl::QUIC::ServerHandshake.new(quic_server_context, SERVER_TRANSPORT_PARAMETERS)
      handshake.receive_crypto_data(Level::Initial, client.client_hello)
      client.receive_initial(handshake.take_crypto_data_to_send(Level::Initial))
      client_finished = client.receive_handshake(handshake.take_crypto_data_to_send(Level::Handshake))
      client_finished[-1] ^= 0x01
      error = expect_raises(Beryl::QUIC::HandshakeError) { handshake.receive_crypto_data(Level::Handshake, client_finished) }
      error.alert_description.should eq(AlertDescription::DecryptError)
      handshake.complete?.should be_false
      expect_raises(Beryl::QUIC::HandshakeError) { handshake.receive_crypto_data(Level::Handshake, Bytes[0]) }
    end

    it "refuses a declared message length over the limit before its body arrives" do
      handshake = Beryl::QUIC::ServerHandshake.new(quic_server_context, SERVER_TRANSPORT_PARAMETERS)
      error = expect_raises(Beryl::QUIC::HandshakeError) { handshake.receive_crypto_data(Level::Initial, Bytes[1, 0x01, 0x00, 0x01]) }
      error.alert_description.should eq(AlertDescription::IllegalParameter)
    end

    it "treats Initial data left unread when the Handshake keys arrive as a PROTOCOL_VIOLATION (§4.1.3)" do
      client_hello = QuicSpecClient.new.client_hello
      handshake = Beryl::QUIC::ServerHandshake.new(quic_server_context, SERVER_TRANSPORT_PARAMETERS)
      trailing = Bytes.new(client_hello.size + 2)
      client_hello.copy_to(trailing)
      trailing[client_hello.size] = 20_u8
      error = expect_raises(Beryl::QUIC::HandshakeError) { handshake.receive_crypto_data(Level::Initial, trailing) }
      error.transport_error_code.should eq(Beryl::QUIC::HandshakeError::PROTOCOL_VIOLATION)
    end

    it "refuses handshake data at a level the handshake is not reading" do
      handshake = Beryl::QUIC::ServerHandshake.new(quic_server_context, SERVER_TRANSPORT_PARAMETERS)
      error = expect_raises(Beryl::QUIC::HandshakeError) { handshake.receive_crypto_data(Level::Handshake, QuicSpecClient.new.client_hello) }
      error.alert_description.should eq(AlertDescription::UnexpectedMessage)
    end

    it "refuses a context that asks for client certificates" do
      context = quic_server_context
      context.client_verify_mode = Beryl::TLS::ClientVerifyMode::Optional
      expect_raises(ArgumentError) { Beryl::QUIC::ServerHandshake.new(context, SERVER_TRANSPORT_PARAMETERS) }
    end
  end
end
