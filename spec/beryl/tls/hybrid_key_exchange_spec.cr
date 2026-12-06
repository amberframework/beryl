require "../../spec_helper"

private alias TLS = Beryl::TLS
private alias Messages = Beryl::TLS::Messages
private alias ExtensionCodec = Beryl::TLS::Messages::ExtensionCodec
private alias MLKEM768 = Beryl::Crypto::V1::MLKEM768
private alias HybridExchange = Beryl::TLS::X25519MLKEM768Exchange

private HYBRID = TLS::NamedGroup::X25519MLKEM768

# Reads through *io* and counts the plaintext handshake records the peer
# sent: before the handshake keys, each is one ClientHello.
private class ClientHelloCountingIO < IO
  getter received = IO::Memory.new

  def initialize(@io : IO)
  end

  def read(slice : Bytes) : Int32
    count = @io.read(slice)
    @received.write(slice[0, count])
    count
  end

  def write(slice : Bytes) : Nil
    @io.write(slice)
  end

  def flush : Nil
    @io.flush
  end

  def close : Nil
    @io.close
  end

  # The number of ClientHello records read: plaintext handshake records
  # (type 22) whose first message is a ClientHello (type 1).
  def client_hello_count : Int32
    bytes = @received.to_slice
    count = 0
    offset = 0
    while offset + 5 <= bytes.size
      count += 1 if bytes[offset] == 22 && offset + 5 < bytes.size && bytes[offset + 5] == 1
      offset += 5 + ((bytes[offset + 3].to_i << 8) | bytes[offset + 4].to_i)
    end
    count
  end
end

# The outcome of one Beryl-to-Beryl handshake on a socket pair.
private record HandshakeResult, client_group : TLS::NamedGroup?, server_group : TLS::NamedGroup?, client_hello_count : Int32

# Connects a client with *client_context* to a server with
# *server_context*, carries one line each way, and returns what both ends
# report together with how many ClientHellos the server read.
private def run_handshake(server_context : TLS::Context::Server, client_context : TLS::Context::Client) : HandshakeResult
  client_io, server_io = UNIXSocket.pair
  counting_io = ClientHelloCountingIO.new(server_io)
  server_result = Channel(TLS::Socket::Server | Exception).new(1)
  spawn do
    server_result.send(TLS::Socket::Server.new(counting_io, server_context, sync_close: true))
  rescue error
    server_io.close
    server_result.send(error)
  end
  client = TLS::Socket::Client.new(client_io, client_context, sync_close: true, hostname: "localhost")
  server = server_result.receive
  raise server if server.is_a?(Exception)
  begin
    client.print "ping\n"
    client.flush
    server.gets.should eq("ping")
    server.print "pong\n"
    server.flush
    client.gets.should eq("pong")
    HandshakeResult.new(client.group, server.group, counting_io.client_hello_count)
  ensure
    client.close
    server.close
  end
end

# The first ClientHello the default client sends, decoded.
private def default_client_hello(client_context : TLS::Context::Client = TlsHarness.client_context) : Messages::ClientHello
  scripted = TlsHarness::ScriptedIO.new(Bytes.empty)
  expect_raises(IO::EOFError) do
    TLS::Socket::Client.new(scripted, client_context, hostname: "localhost")
  end
  record = scripted.output.to_slice
  length = (record[3].to_i << 8) | record[4].to_i
  Messages::ClientHello.decode(Messages.unwrap(record[5, length])[1])
end

# A ClientHello record like the default client's, with its key_share
# replaced by *list_of_entries*.
private def client_hello_record_with_shares(list_of_entries : Array(ExtensionCodec::KeyShareEntry)) : Bytes
  hello = default_client_hello
  hello.list_of_extensions = hello.list_of_extensions.map do |extension|
    if extension.type_value == TLS::ExtensionType::KeyShare.value
      Messages::Extension.new(extension.type_value, ExtensionCodec.encode_client_key_shares(list_of_entries))
    else
      extension
    end
  end
  message = hello.encode
  Bytes[22, 3, 1, (message.size >> 8).to_u8, (message.size & 0xFF).to_u8] + message
end

# The alert a hybrid-only server raises for a ClientHello whose
# X25519MLKEM768 share is *key_exchange*.
private def server_alert_for_client_share(key_exchange : Bytes) : TLS::AlertDescription
  record = client_hello_record_with_shares([ExtensionCodec::KeyShareEntry.new(HYBRID.value, key_exchange)])
  server_context = TlsHarness.server_context
  server_context.list_of_groups = [HYBRID]
  error = expect_raises(TLS::Error) { TLS::Socket::Server.new(TlsHarness::ScriptedIO.new(record), server_context) }
  error.alert_description
end

# The alert the default client raises for a ServerHello whose
# X25519MLKEM768 share is *key_exchange*.
private def client_alert_for_server_share(key_exchange : Bytes) : TLS::AlertDescription
  server_hello = Messages::ServerHello.new(Random::Secure.random_bytes(32), Bytes.empty, TLS::CipherSuite::TLS_AES_128_GCM_SHA256.value, [
    Messages::Extension.new(TLS::ExtensionType::KeyShare.value, ExtensionCodec.encode_server_key_share(ExtensionCodec::KeyShareEntry.new(HYBRID.value, key_exchange))),
    Messages::Extension.new(TLS::ExtensionType::SupportedVersions.value, ExtensionCodec.encode_selected_version(TLS::ProtocolVersion::TLS_1_3)),
  ]).encode
  record = Bytes[22, 3, 3, (server_hello.size >> 8).to_u8, (server_hello.size & 0xFF).to_u8] + server_hello
  client_context = TlsHarness.client_context
  client_context.is_middlebox_compatible = false
  error = expect_raises(TLS::Error) do
    TLS::Socket::Client.new(TlsHarness::ScriptedIO.new(record), client_context, hostname: "localhost")
  end
  error.alert_description
end

# The alert the default client raises for a HelloRetryRequest that asks for
# *group_value*.
private def client_alert_for_hello_retry_request(group_value : UInt16) : TLS::AlertDescription
  hello_retry_request = Messages::ServerHello.new(Messages::HELLO_RETRY_REQUEST_RANDOM, Bytes.empty, TLS::CipherSuite::TLS_AES_128_GCM_SHA256.value, [
    Messages::Extension.new(TLS::ExtensionType::KeyShare.value, ExtensionCodec.encode_selected_group(group_value)),
    Messages::Extension.new(TLS::ExtensionType::SupportedVersions.value, ExtensionCodec.encode_selected_version(TLS::ProtocolVersion::TLS_1_3)),
  ]).encode
  record = Bytes[22, 3, 3, (hello_retry_request.size >> 8).to_u8, (hello_retry_request.size & 0xFF).to_u8] + hello_retry_request
  client_context = TlsHarness.client_context
  client_context.is_middlebox_compatible = false
  error = expect_raises(TLS::Error) do
    TLS::Socket::Client.new(TlsHarness::ScriptedIO.new(record), client_context, hostname: "localhost")
  end
  error.alert_description
end

# Whether every byte of *bytes* is zero.
private def all_zero?(bytes : Bytes) : Bool
  bytes.all?(&.zero?)
end

# A valid client share: an encapsulation key, then an X25519 key.
private def valid_client_share : Bytes
  HybridExchange.new(MLKEM768::DecapsulationKey.generate, Beryl::Crypto::V1::X25519::PrivateKey.generate).public_key_bytes
end

# Writes through to *io*, flipping the first byte of the ML-KEM ciphertext
# in the server's X25519MLKEM768 key share as it passes.
private class CiphertextTamperingIO < IO
  # The key_share entry's start: group 0x11EC, then its length, 1,120.
  SHARE_HEADER = Bytes[0x11, 0xEC, 0x04, 0x60]

  @has_tampered = false

  def initialize(@io : IO)
  end

  def read(slice : Bytes) : Int32
    @io.read(slice)
  end

  def write(slice : Bytes) : Nil
    unless @has_tampered
      (0..slice.size - SHARE_HEADER.size - 1).each do |offset|
        next unless slice[offset, SHARE_HEADER.size] == SHARE_HEADER
        slice = slice.dup
        slice[offset + SHARE_HEADER.size] ^= 1
        @has_tampered = true
        break
      end
    end
    @io.write(slice)
  end

  def flush : Nil
    @io.flush
  end

  def close : Nil
    @io.close
  end
end

describe "Beryl::TLS X25519MLKEM768" do
  context "defaults" do
    it "lists X25519MLKEM768 first, then X25519 and secp256r1" do
      TLS::Context::Server.new.list_of_groups.should eq([HYBRID, TLS::NamedGroup::X25519, TLS::NamedGroup::Secp256r1])
      TLS::Context::Client.new.list_of_groups.should eq([HYBRID, TLS::NamedGroup::X25519, TLS::NamedGroup::Secp256r1])
    end

    it "sends key shares for X25519MLKEM768 and X25519 in the first ClientHello, after GREASE" do
      TLS::Context::Client.new.list_of_key_share_groups.should eq([HYBRID, TLS::NamedGroup::X25519])
      hello = default_client_hello
      list_of_shares = ExtensionCodec.decode_client_key_shares(hello.extension(TLS::ExtensionType::KeyShare) || fail "no key_share")
      list_of_shares.size.should eq(3)
      # GREASE values are 0x?A?A (RFC 8701).
      (list_of_shares[0].group_value & 0x0F0F).should eq(0x0A0A)
      list_of_shares[1].group_value.should eq(HYBRID.value)
      list_of_shares[1].key_exchange.size.should eq(1216)
      list_of_shares[2].group_value.should eq(TLS::NamedGroup::X25519.value)
      list_of_shares[2].key_exchange.size.should eq(32)
      list_of_groups = ExtensionCodec.decode_u16_list(hello.extension(TLS::ExtensionType::SupportedGroups) || fail "no supported_groups")
      list_of_groups[1..].should eq([HYBRID.value, TLS::NamedGroup::X25519.value, TLS::NamedGroup::Secp256r1.value])
    end

    it "keeps the ClientHello in one record, within the handshake limit" do
      scripted = TlsHarness::ScriptedIO.new(Bytes.empty)
      expect_raises(IO::EOFError) { TLS::Socket::Client.new(scripted, TlsHarness.client_context, hostname: "localhost") }
      record = scripted.output.to_slice
      length = (record[3].to_i << 8) | record[4].to_i
      # The whole first flight is one record: header plus a ClientHello of
      # about 1.7 KB, far under 16 KiB per record and 64 KiB per message.
      record.size.should eq(5 + length)
      length.should be > 1216
      length.should be < TLS::Limits.new.largest_handshake_message_bytesize
    end

    it "marks X25519MLKEM768 supported and post-quantum, and only it" do
      TLS::NamedGroup.supported_value?(0x11EC_u16).should be_true
      TLS::NamedGroup.from_value(0x11EC_u16).should eq(HYBRID)
      HYBRID.post_quantum?.should be_true
      TLS::NamedGroup::X25519.post_quantum?.should be_false
      TLS::NamedGroup::Secp256r1.post_quantum?.should be_false
    end
  end

  context "Beryl to Beryl" do
    it "negotiates X25519MLKEM768 with the defaults, in one round trip" do
      result = run_handshake(TlsHarness.server_context, TlsHarness.client_context)
      result.client_group.should eq(HYBRID)
      result.server_group.should eq(HYBRID)
      result.client_hello_count.should eq(1)
    end

    it "negotiates X25519MLKEM768 without GREASE or middlebox compatibility mode" do
      client_context = TlsHarness.client_context
      client_context.is_sending_grease = false
      client_context.is_middlebox_compatible = false
      result = run_handshake(TlsHarness.server_context, client_context)
      result.client_group.should eq(HYBRID)
      result.client_hello_count.should eq(1)
    end

    it "negotiates X25519MLKEM768 when both ends read records of at most 64 bytes" do
      server_context = TlsHarness.server_context
      server_context.limits = TLS::Limits.new(record_size_limit: 64)
      client_context = TlsHarness.client_context
      client_context.limits = TLS::Limits.new(record_size_limit: 64)
      run_handshake(server_context, client_context).client_group.should eq(HYBRID)
    end

    it "lets a server without ML-KEM pick X25519 from the default ClientHello, with no HelloRetryRequest" do
      server_context = TlsHarness.server_context
      server_context.list_of_groups = [TLS::NamedGroup::X25519, TLS::NamedGroup::Secp256r1]
      result = run_handshake(server_context, TlsHarness.client_context)
      result.client_group.should eq(TLS::NamedGroup::X25519)
      result.server_group.should eq(TLS::NamedGroup::X25519)
      result.client_hello_count.should eq(1)
    end

    it "falls back to X25519 through a HelloRetryRequest when the client sends only an X25519MLKEM768 share" do
      server_context = TlsHarness.server_context
      server_context.list_of_groups = [TLS::NamedGroup::X25519]
      client_context = TlsHarness.client_context
      client_context.list_of_key_share_groups = [HYBRID]
      result = run_handshake(server_context, client_context)
      result.client_group.should eq(TLS::NamedGroup::X25519)
      result.client_hello_count.should eq(2)
    end

    it "falls back through a HelloRetryRequest without GREASE or middlebox compatibility mode" do
      server_context = TlsHarness.server_context
      server_context.list_of_groups = [TLS::NamedGroup::X25519]
      client_context = TlsHarness.client_context
      client_context.list_of_key_share_groups = [HYBRID]
      client_context.is_sending_grease = false
      client_context.is_middlebox_compatible = false
      result = run_handshake(server_context, client_context)
      result.client_group.should eq(TLS::NamedGroup::X25519)
      result.client_hello_count.should eq(2)
    end

    it "asks with a HelloRetryRequest for X25519MLKEM768 when the client lists it without a share" do
      client_context = TlsHarness.client_context
      client_context.list_of_key_share_groups = [TLS::NamedGroup::X25519]
      result = run_handshake(TlsHarness.server_context, client_context)
      result.client_group.should eq(HYBRID)
      result.server_group.should eq(HYBRID)
      result.client_hello_count.should eq(2)
    end

    it "picks X25519 with no HelloRetryRequest when the client does not list X25519MLKEM768" do
      client_context = TlsHarness.client_context
      client_context.list_of_groups = [TLS::NamedGroup::X25519, TLS::NamedGroup::Secp256r1]
      client_context.list_of_key_share_groups = [TLS::NamedGroup::X25519]
      result = run_handshake(TlsHarness.server_context, client_context)
      result.client_group.should eq(TLS::NamedGroup::X25519)
      result.client_hello_count.should eq(1)
    end

    it "follows a server that ranks X25519 above X25519MLKEM768" do
      server_context = TlsHarness.server_context
      server_context.list_of_groups = [TLS::NamedGroup::X25519, HYBRID]
      result = run_handshake(server_context, TlsHarness.client_context)
      result.client_group.should eq(TLS::NamedGroup::X25519)
      result.client_hello_count.should eq(1)
    end

    it "resumes a session over X25519MLKEM768 with a fresh key exchange" do
      server_context = TlsHarness.server_context
      client_context = TlsHarness.client_context
      run_handshake(server_context, client_context).client_group.should eq(HYBRID)
      client_context.session_cache.size.should eq(1)
      TlsHarness.connect(server_context, client_context) do |client, server|
        raise client if client.is_a?(Exception)
        raise server if server.is_a?(Exception)
        client.resumed?.should be_true
        client.group.should eq(HYBRID)
      end
    end
  end

  context "malformed shares (illegal_parameter)" do
    it "is refused by the server when the client share is not 1,216 bytes" do
      share = valid_client_share
      # An empty share is a decode_error in the key_share codec itself.
      {1, 32, 1184, 1215}.each do |size|
        server_alert_for_client_share(share[0, size]).should eq(TLS::AlertDescription::IllegalParameter)
      end
      server_alert_for_client_share(share + Bytes[0]).should eq(TLS::AlertDescription::IllegalParameter)
    end

    it "is refused by the server when the encapsulation key fails the FIPS 203 §7.2 check" do
      share = valid_client_share
      # The first 12-bit coefficient becomes 4095, not below q = 3329.
      share[0] = 0xFF
      share[1] |= 0x0F
      server_alert_for_client_share(share).should eq(TLS::AlertDescription::IllegalParameter)
    end

    it "is refused by the server when the client's X25519 key is of small order" do
      share = valid_client_share
      share[1184, 32].fill(0)
      server_alert_for_client_share(share).should eq(TLS::AlertDescription::IllegalParameter)
    end

    it "is refused by the client when the server share is not 1,120 bytes" do
      {1, 32, 1088, 1119, 1121}.each do |size|
        client_alert_for_server_share(Bytes.new(size, 9_u8)).should eq(TLS::AlertDescription::IllegalParameter)
      end
    end

    it "is refused by the client when the server's X25519 key is of small order" do
      server_share = HybridExchange.respond(valid_client_share, TLS::HandshakeRandomness.new).server_key_exchange
      server_share[1088, 32].fill(0)
      client_alert_for_server_share(server_share).should eq(TLS::AlertDescription::IllegalParameter)
    end
  end

  context "a HelloRetryRequest for a group the client already sent a share for (illegal_parameter)" do
    it "is refused when it names X25519MLKEM768" do
      client_alert_for_hello_retry_request(HYBRID.value).should eq(TLS::AlertDescription::IllegalParameter)
    end

    it "is refused when it names X25519, the second default share" do
      client_alert_for_hello_retry_request(TLS::NamedGroup::X25519.value).should eq(TLS::AlertDescription::IllegalParameter)
    end
  end

  context "wiping private keys" do
    it "zeroes the X25519 and secp256r1 keys of an exchange" do
      x25519_key = Beryl::Crypto::V1::X25519::PrivateKey.generate
      TLS::X25519Exchange.new(x25519_key).wipe
      all_zero?(x25519_key.to_slice).should be_true
      p256_key = Beryl::Crypto::V1::P256::PrivateKey.generate
      TLS::Secp256r1Exchange.new(p256_key).wipe
      all_zero?(p256_key.to_slice).should be_true
    end

    it "zeroes the ML-KEM secret vector and implicit-rejection seed and the X25519 key of a hybrid exchange" do
      decapsulation_key = MLKEM768::DecapsulationKey.generate
      x25519_key = Beryl::Crypto::V1::X25519::PrivateKey.generate
      HybridExchange.new(decapsulation_key, x25519_key).wipe
      expanded = decapsulation_key.to_slice
      # ByteEncode₁₂(ŝ) is the first 1,152 bytes and z the last 32.
      all_zero?(expanded[0, 1152]).should be_true
      all_zero?(expanded[expanded.size - 32, 32]).should be_true
      all_zero?(x25519_key.to_slice).should be_true
    end

    it "zeroes the server's ephemeral key once it has answered, for every group" do
      {HYBRID, TLS::NamedGroup::X25519}.each do |group|
        randomness = TlsHarness::FixedRandomness.new
        server_key = Beryl::Crypto::V1::X25519::PrivateKey.generate
        randomness.list_of_x25519_keys << server_key
        client = TLS::KeyExchange.generate(group, TLS::HandshakeRandomness.new)
        TLS::KeyExchange.respond(group, client.public_key_bytes, randomness)
        all_zero?(server_key.to_slice).should be_true
      end
      randomness = TlsHarness::FixedRandomness.new
      server_p256_key = Beryl::Crypto::V1::P256::PrivateKey.generate
      randomness.list_of_p256_keys << server_p256_key
      client = TLS::KeyExchange.generate(TLS::NamedGroup::Secp256r1, TLS::HandshakeRandomness.new)
      TLS::KeyExchange.respond(TLS::NamedGroup::Secp256r1, client.public_key_bytes, randomness)
      all_zero?(server_p256_key.to_slice).should be_true
    end

    it "zeroes the server's ephemeral key when the client's share is refused" do
      randomness = TlsHarness::FixedRandomness.new
      server_key = Beryl::Crypto::V1::X25519::PrivateKey.generate
      randomness.list_of_x25519_keys << server_key
      share = valid_client_share
      share[1184, 32].fill(0)
      expect_raises(TLS::Error) { TLS::KeyExchange.respond(HYBRID, share, randomness) }
      all_zero?(server_key.to_slice).should be_true
    end

    it "zeroes both of the client's default exchanges once the handshake has its secret" do
      randomness = TlsHarness::FixedRandomness.new
      decapsulation_key = MLKEM768::DecapsulationKey.generate
      hybrid_x25519_key = Beryl::Crypto::V1::X25519::PrivateKey.generate
      x25519_key = Beryl::Crypto::V1::X25519::PrivateKey.generate
      randomness.list_of_mlkem768_keys << decapsulation_key
      randomness.list_of_x25519_keys << hybrid_x25519_key << x25519_key
      client_context = TlsHarness.client_context
      client_context.randomness = randomness
      run_handshake(TlsHarness.server_context, client_context).client_group.should eq(HYBRID)
      all_zero?(decapsulation_key.to_slice[0, 1152]).should be_true
      all_zero?(hybrid_x25519_key.to_slice).should be_true
      all_zero?(x25519_key.to_slice).should be_true
    end

    it "zeroes the first shares' keys when a HelloRetryRequest replaces them" do
      randomness = TlsHarness::FixedRandomness.new
      decapsulation_key = MLKEM768::DecapsulationKey.generate
      hybrid_x25519_key = Beryl::Crypto::V1::X25519::PrivateKey.generate
      randomness.list_of_mlkem768_keys << decapsulation_key
      randomness.list_of_x25519_keys << hybrid_x25519_key
      client_context = TlsHarness.client_context
      client_context.randomness = randomness
      client_context.list_of_key_share_groups = [HYBRID]
      server_context = TlsHarness.server_context
      server_context.list_of_groups = [TLS::NamedGroup::Secp256r1]
      result = run_handshake(server_context, client_context)
      result.client_group.should eq(TLS::NamedGroup::Secp256r1)
      result.client_hello_count.should eq(2)
      all_zero?(decapsulation_key.to_slice[0, 1152]).should be_true
      all_zero?(hybrid_x25519_key.to_slice).should be_true
    end
  end

  context "GREASE" do
    it "leads signature_algorithms and signature_algorithms_cert with one GREASE value (RFC 8701 §2)" do
      hello = default_client_hello
      list_of_schemes = ExtensionCodec.decode_u16_list(hello.extension(TLS::ExtensionType::SignatureAlgorithms) || fail "no signature_algorithms")
      list_of_certificate_schemes = ExtensionCodec.decode_u16_list(hello.extension(TLS::ExtensionType::SignatureAlgorithmsCert) || fail "no signature_algorithms_cert")
      (list_of_schemes[0] & 0x0F0F).should eq(0x0A0A)
      list_of_certificate_schemes[0].should eq(list_of_schemes[0])
      list_of_schemes[1..].none? { |value| value & 0x0F0F == 0x0A0A }.should be_true
    end

    it "leaves signature_algorithms without GREASE when GREASE is off" do
      client_context = TlsHarness.client_context
      client_context.is_sending_grease = false
      hello = default_client_hello(client_context)
      list_of_schemes = ExtensionCodec.decode_u16_list(hello.extension(TLS::ExtensionType::SignatureAlgorithms) || fail "no signature_algorithms")
      list_of_schemes.should eq(client_context.list_of_signature_schemes.map(&.value))
    end
  end

  context "supported groups" do
    it "lists exactly the groups KeyExchange.generate has an exchange for" do
      TLS::NamedGroup.values.select(&.supported?).should eq([TLS::NamedGroup::Secp256r1, TLS::NamedGroup::X25519, HYBRID, TLS::NamedGroup::MLKEM1024])
      TLS::NamedGroup.values.select(&.supported?).each do |group|
        TLS::NamedGroup.supported_value?(group.value).should be_true
        TLS::KeyExchange.generate(group, TLS::HandshakeRandomness.new).group.should eq(group)
      end
      TLS::NamedGroup.supported_value?(TLS::NamedGroup::Secp384r1.value).should be_false
      TLS::NamedGroup.supported_value?(0x0A0A_u16).should be_false
    end
  end

  context "a tampered ciphertext" do
    it "decapsulates to another secret, so the client cannot open the server's flight (bad_record_mac)" do
      client_io, server_io = UNIXSocket.pair
      server_done = Channel(Exception?).new(1)
      spawn do
        TLS::Socket::Server.new(CiphertextTamperingIO.new(server_io), TlsHarness.server_context, sync_close: true)
        server_done.send(nil)
      rescue error
        server_io.close
        server_done.send(error)
      end
      error = expect_raises(TLS::Error) do
        TLS::Socket::Client.new(client_io, TlsHarness.client_context, sync_close: true, hostname: "localhost")
      end
      error.alert_description.should eq(TLS::AlertDescription::BadRecordMac)
      client_io.close
      server_done.receive.should be_a(Exception)
    end
  end

  context "the exchange" do
    it "gives both ends the same 64-byte secret: ML-KEM's, then X25519's" do
      client = TLS::KeyExchange.generate(HYBRID, TLS::HandshakeRandomness.new)
      client_share = client.public_key_bytes
      client_share.size.should eq(1216)
      response = TLS::KeyExchange.respond(HYBRID, client_share, TLS::HandshakeRandomness.new)
      response.server_key_exchange.size.should eq(1120)
      client_secret = client.shared_secret(response.server_key_exchange)
      client_secret.size.should eq(64)
      client_secret.should eq(response.shared_secret)
    end

    it "places each part where draft-ietf-tls-ecdhe-mlkem puts it" do
      decapsulation_key = MLKEM768::DecapsulationKey.generate
      x25519_key = Beryl::Crypto::V1::X25519::PrivateKey.generate
      client = HybridExchange.new(decapsulation_key, x25519_key)
      client_share = client.public_key_bytes
      client_share[0, 1184].should eq(decapsulation_key.encapsulation_key.to_slice)
      client_share[1184, 32].should eq(x25519_key.public_key.to_slice)

      response = HybridExchange.respond(client_share, TLS::HandshakeRandomness.new)
      ciphertext = response.server_key_exchange[0, 1088]
      server_x25519_public_key = Beryl::Crypto::V1::X25519::PublicKey.new(response.server_key_exchange[1088, 32])
      response.shared_secret[0, 32].should eq(decapsulation_key.decapsulate(ciphertext))
      response.shared_secret[32, 32].should eq(x25519_key.shared_secret(server_x25519_public_key))
    end

    it "answers an (EC)DHE share as before: a fresh key and its shared secret" do
      {TLS::NamedGroup::X25519, TLS::NamedGroup::Secp256r1}.each do |group|
        client = TLS::KeyExchange.generate(group, TLS::HandshakeRandomness.new)
        response = TLS::KeyExchange.respond(group, client.public_key_bytes, TLS::HandshakeRandomness.new)
        client.shared_secret(response.server_key_exchange).should eq(response.shared_secret)
      end
    end
  end
end
