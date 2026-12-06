require "../../spec_helper"

private alias TLS = Beryl::TLS
private alias MLKEM1024 = Beryl::Crypto::V1::MLKEM1024
private alias Messages = Beryl::TLS::Messages
private alias ExtensionCodec = Beryl::TLS::Messages::ExtensionCodec

private PURE = TLS::NamedGroup::MLKEM1024

# What both ends of one Beryl-to-Beryl handshake report.
private record NegotiatedConnection, client_group : TLS::NamedGroup?, server_group : TLS::NamedGroup?, cipher_suite : TLS::CipherSuite

# Connects a client with *client_context* to a server with
# *server_context*, carries one line each way, and returns what the two
# ends negotiated.
private def negotiate(server_context : TLS::Context::Server, client_context : TLS::Context::Client) : NegotiatedConnection
  client_io, server_io = UNIXSocket.pair
  server_result = Channel(TLS::Socket::Server | Exception).new(1)
  spawn do
    server_result.send(TLS::Socket::Server.new(server_io, server_context, sync_close: true))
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
    NegotiatedConnection.new(client.group, server.group, client.cipher_suite)
  ensure
    client.close
    server.close
  end
end

# A client context that offers ML-KEM-1024 alone, with its share in the
# first ClientHello.
private def mlkem1024_client_context : TLS::Context::Client
  client_context = TlsHarness.client_context
  client_context.list_of_groups = [PURE]
  client_context.list_of_key_share_groups = [PURE]
  client_context
end

# The first ClientHello a client with *client_context* sends, decoded.
private def first_client_hello(client_context : TLS::Context::Client) : Messages::ClientHello
  scripted = TlsHarness::ScriptedIO.new(Bytes.empty)
  expect_raises(IO::EOFError) do
    TLS::Socket::Client.new(scripted, client_context, hostname: "localhost")
  end
  record = scripted.output.to_slice
  length = (record[3].to_i << 8) | record[4].to_i
  record.size.should eq(5 + length)
  Messages::ClientHello.decode(Messages.unwrap(record[5, length])[1])
end

# The alert a `TLS::Error` raised by the block carries.
private def alert_of(&) : TLS::AlertDescription
  error = expect_raises(TLS::Error) { yield }
  error.alert_description
end

# Writes through to *io*, flipping the first byte of the ML-KEM-1024
# ciphertext in the server's key share as it passes.
private class CiphertextAlteringIO < IO
  # The key_share entry's start: group 0x0202, then its length, 1,568.
  SHARE_HEADER = Bytes[0x02, 0x02, 0x06, 0x20]

  @has_altered = false

  def initialize(@io : IO)
  end

  def read(slice : Bytes) : Int32
    @io.read(slice)
  end

  def write(slice : Bytes) : Nil
    unless @has_altered
      (0..slice.size - SHARE_HEADER.size - 1).each do |offset|
        next unless slice[offset, SHARE_HEADER.size] == SHARE_HEADER
        slice = slice.dup
        slice[offset + SHARE_HEADER.size] ^= 1
        @has_altered = true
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

describe "Beryl::TLS MLKEM1024" do
  context "the group" do
    it "has codepoint 0x0202, is supported and post-quantum" do
      PURE.value.should eq(0x0202_u16)
      TLS::NamedGroup.supported_value?(0x0202_u16).should be_true
      PURE.supported?.should be_true
      PURE.post_quantum?.should be_true
    end

    it "stays out of the default groups and key shares" do
      TLS::Context::Server.new.list_of_groups.should_not contain(PURE)
      TLS::Context::Client.new.list_of_groups.should_not contain(PURE)
      TLS::Context::Client.new.list_of_key_share_groups.should_not contain(PURE)
    end

    it "sends its 1,568-byte encapsulation key as the share, in one ClientHello record" do
      client_context = mlkem1024_client_context
      client_context.is_sending_grease = false
      hello = first_client_hello(client_context)
      list_of_shares = ExtensionCodec.decode_client_key_shares(hello.extension(TLS::ExtensionType::KeyShare) || fail "no key_share")
      list_of_shares.size.should eq(1)
      list_of_shares[0].group_value.should eq(0x0202_u16)
      list_of_shares[0].key_exchange.size.should eq(1568)
      list_of_groups = ExtensionCodec.decode_u16_list(hello.extension(TLS::ExtensionType::SupportedGroups) || fail "no supported_groups")
      list_of_groups.should eq([0x0202_u16])
    end
  end

  context "Beryl to Beryl" do
    it "negotiates MLKEM1024 when both ends list it alone" do
      server_context = TlsHarness.server_context
      server_context.list_of_groups = [PURE]
      connection = negotiate(server_context, mlkem1024_client_context)
      connection.client_group.should eq(PURE)
      connection.server_group.should eq(PURE)
    end

    it "negotiates MLKEM1024 with TLS_AES_256_GCM_SHA384 when both ends allow that suite alone" do
      server_context = TlsHarness.server_context
      server_context.list_of_groups = [PURE]
      server_context.list_of_cipher_suites = [TLS::CipherSuite::TLS_AES_256_GCM_SHA384]
      client_context = mlkem1024_client_context
      client_context.list_of_cipher_suites = [TLS::CipherSuite::TLS_AES_256_GCM_SHA384]
      connection = negotiate(server_context, client_context)
      connection.client_group.should eq(PURE)
      connection.cipher_suite.should eq(TLS::CipherSuite::TLS_AES_256_GCM_SHA384)
    end

    it "is asked for with a HelloRetryRequest when the client lists it first without a share" do
      server_context = TlsHarness.server_context
      server_context.list_of_groups = [PURE, TLS::NamedGroup::X25519]
      client_context = TlsHarness.client_context
      client_context.list_of_groups = [PURE, TLS::NamedGroup::X25519]
      client_context.list_of_key_share_groups = [TLS::NamedGroup::X25519]
      connection = negotiate(server_context, client_context)
      connection.client_group.should eq(PURE)
      connection.server_group.should eq(PURE)
    end

    it "leaves a default client and an MLKEM1024-first server on X25519MLKEM768" do
      server_context = TlsHarness.server_context
      server_context.list_of_groups = [PURE, TLS::NamedGroup::X25519MLKEM768, TLS::NamedGroup::X25519]
      connection = negotiate(server_context, TlsHarness.client_context)
      connection.client_group.should eq(TLS::NamedGroup::X25519MLKEM768)
    end

    it "fails with handshake_failure when the server lists MLKEM1024 alone and the client does not offer it" do
      server_context = TlsHarness.server_context
      server_context.list_of_groups = [PURE]
      client_io, server_io = UNIXSocket.pair
      server_error = Channel(Exception?).new(1)
      spawn do
        TLS::Socket::Server.new(server_io, server_context, sync_close: true)
        server_error.send(nil)
      rescue error
        server_io.close
        server_error.send(error)
      end
      client_error = expect_raises(TLS::Error) do
        TLS::Socket::Client.new(client_io, TlsHarness.client_context, sync_close: true, hostname: "localhost")
      end
      client_io.close
      # The server sends the alert and the client reports the one it received.
      error = server_error.receive.should be_a(TLS::Error)
      error.alert_description.should eq(TLS::AlertDescription::HandshakeFailure)
      client_error.alert_description.should eq(TLS::AlertDescription::HandshakeFailure)
    end
  end

  context "the key exchange" do
    it "gives both ends the same 32-byte secret from shares of 1,568 bytes" do
      client = TLS::KeyExchange.generate(PURE, TLS::HandshakeRandomness.new)
      client.public_key_bytes.size.should eq(1568)
      response = TLS::KeyExchange.respond(PURE, client.public_key_bytes, TLS::HandshakeRandomness.new)
      response.server_key_exchange.size.should eq(1568)
      response.shared_secret.size.should eq(32)
      client.shared_secret(response.server_key_exchange).should eq(response.shared_secret)
    end

    it "uses fresh randomness for each ciphertext to the same encapsulation key" do
      client = TLS::KeyExchange.generate(PURE, TLS::HandshakeRandomness.new)
      first = TLS::KeyExchange.respond(PURE, client.public_key_bytes, TLS::HandshakeRandomness.new)
      second = TLS::KeyExchange.respond(PURE, client.public_key_bytes, TLS::HandshakeRandomness.new)
      first.server_key_exchange.should_not eq(second.server_key_exchange)
      first.shared_secret.should_not eq(second.shared_secret)
    end

    it "refuses a client share of the wrong length with illegal_parameter" do
      {0, 1184, 1567, 1569, 1600}.each do |bytesize|
        alert_of { TLS::KeyExchange.respond(PURE, Bytes.new(bytesize), TLS::HandshakeRandomness.new) }
          .should eq(TLS::AlertDescription::IllegalParameter)
      end
    end

    it "refuses a client encapsulation key with a coefficient not below q with illegal_parameter (FIPS 203 §7.2)" do
      share = TLS::KeyExchange.generate(PURE, TLS::HandshakeRandomness.new).public_key_bytes
      # The first coefficient set to 3329 = q.
      share[0] = 0x01_u8
      share[1] = (share[1] & 0xf0_u8) | 0x0d_u8
      alert_of { TLS::KeyExchange.respond(PURE, share, TLS::HandshakeRandomness.new) }
        .should eq(TLS::AlertDescription::IllegalParameter)
    end

    it "refuses a server share of the wrong length with illegal_parameter" do
      client = TLS::KeyExchange.generate(PURE, TLS::HandshakeRandomness.new)
      {0, 1088, 1567, 1569}.each do |bytesize|
        alert_of { client.shared_secret(Bytes.new(bytesize)) }.should eq(TLS::AlertDescription::IllegalParameter)
      end
    end

    it "derives a different secret from an altered ciphertext (implicit rejection)" do
      client = TLS::KeyExchange.generate(PURE, TLS::HandshakeRandomness.new)
      response = TLS::KeyExchange.respond(PURE, client.public_key_bytes, TLS::HandshakeRandomness.new)
      altered = response.server_key_exchange.dup
      altered[700] ^= 1_u8
      client.shared_secret(altered).should_not eq(response.shared_secret)
    end

    it "cannot open the server's first encrypted record after a ciphertext altered in flight (bad_record_mac)" do
      server_context = TlsHarness.server_context
      server_context.list_of_groups = [PURE]
      client_io, server_io = UNIXSocket.pair
      server_done = Channel(Exception?).new(1)
      spawn do
        TLS::Socket::Server.new(CiphertextAlteringIO.new(server_io), server_context, sync_close: true)
        server_done.send(nil)
      rescue error
        server_io.close
        server_done.send(error)
      end
      error = expect_raises(TLS::Error) do
        TLS::Socket::Client.new(client_io, mlkem1024_client_context, sync_close: true, hostname: "localhost")
      end
      error.alert_description.should eq(TLS::AlertDescription::BadRecordMac)
      client_io.close
      server_done.receive.should be_a(Exception)
    end

    it "zeroes the ML-KEM secret vector and implicit-rejection seed when wiped" do
      decapsulation_key = MLKEM1024::DecapsulationKey.generate
      TLS::MLKEM1024Exchange.new(decapsulation_key).wipe
      expanded = decapsulation_key.to_slice
      # ByteEncode₁₂(ŝ) is the first 1,536 bytes and z the last 32.
      expanded[0, 1536].all?(&.zero?).should be_true
      expanded[expanded.size - 32, 32].all?(&.zero?).should be_true
    end

    it "zeroes the client's key once the handshake has its secret" do
      randomness = TlsHarness::FixedRandomness.new
      decapsulation_key = MLKEM1024::DecapsulationKey.generate
      randomness.list_of_mlkem1024_keys << decapsulation_key
      client_context = mlkem1024_client_context
      client_context.randomness = randomness
      server_context = TlsHarness.server_context
      server_context.list_of_groups = [PURE]
      negotiate(server_context, client_context).client_group.should eq(PURE)
      decapsulation_key.to_slice[0, 1536].all?(&.zero?).should be_true
    end
  end
end
