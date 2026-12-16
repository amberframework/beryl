require "../../spec_helper"
require "log/spec"

private alias TLS = Beryl::TLS
private alias Messages = Beryl::TLS::Messages
private alias ExtensionCodec = Beryl::TLS::Messages::ExtensionCodec
private alias P384 = Beryl::Crypto::V1::P384

private SECP384R1 = TLS::NamedGroup::Secp384r1
private HYBRID    = TLS::NamedGroup::X25519MLKEM768

# A share as a peer sends it: the uncompressed point of a fresh P-384 key,
# 0x04 || X || Y, 97 bytes.
private def valid_share : Bytes
  P384::PrivateKey.generate.public_key.to_uncompressed
end

# The ClientHellos the server read through *counting_io*, decoded, in order.
private def client_hellos_read(counting_io : TlsHarness::ClientHelloCountingIO) : Array(Messages::ClientHello)
  bytes = counting_io.received.to_slice
  list_of_hellos = [] of Messages::ClientHello
  offset = 0
  while offset + 5 <= bytes.size
    length = (bytes[offset + 3].to_i << 8) | bytes[offset + 4].to_i
    if bytes[offset] == 22 && bytes[offset + 5] == 1
      list_of_hellos << Messages::ClientHello.decode(Messages.unwrap(bytes[offset + 5, length])[1])
    end
    offset += 5 + length
  end
  list_of_hellos
end

# The key shares of *hello*, GREASE left out.
private def shares_of(hello : Messages::ClientHello) : Array(ExtensionCodec::KeyShareEntry)
  contents = hello.extension(TLS::ExtensionType::KeyShare) || raise "no key_share"
  ExtensionCodec.decode_client_key_shares(contents).reject { |entry| entry.group_value & 0x0F0F == 0x0A0A }
end

# The groups a finished handshake reports at each end, and the
# ClientHellos the server read.
private record HandshakeResult, client_group : TLS::NamedGroup?, server_group : TLS::NamedGroup?,
  list_of_client_hellos : Array(Messages::ClientHello)

# Connects *client_context* to *server_context* over a socket pair,
# carries one line each way, and reports what both ends negotiated.
private def run_handshake(server_context : TLS::Context::Server, client_context : TLS::Context::Client) : HandshakeResult
  client_io, server_io = UNIXSocket.pair
  counting_io = TlsHarness::ClientHelloCountingIO.new(server_io)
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
    HandshakeResult.new(client.group, server.group, client_hellos_read(counting_io))
  ensure
    client.close
    server.close
  end
end

# What a server that takes secp384r1 alone does with a first ClientHello
# whose one share, for secp384r1, is *key_exchange*: nil when it took the
# share and answered (it then reads past the end of the script), or the
# alert it ends the handshake with.
private def server_alert_for_client_share(key_exchange : Bytes) : TLS::AlertDescription?
  client_context = TlsHarness.client_context
  client_context.list_of_key_share_groups = [SECP384R1]
  client_context.is_sending_grease = false
  scripted = TlsHarness::ScriptedIO.new(Bytes.empty)
  expect_raises(IO::EOFError) { TLS::Socket::Client.new(scripted, client_context, hostname: "localhost") }
  record = scripted.output.to_slice
  hello = Messages::ClientHello.decode(Messages.unwrap(record[5, record.size - 5])[1])
  hello.list_of_extensions = hello.list_of_extensions.map do |extension|
    if extension.type_value == TLS::ExtensionType::KeyShare.value
      Messages::Extension.new(extension.type_value, ExtensionCodec.encode_client_key_shares([ExtensionCodec::KeyShareEntry.new(SECP384R1.value, key_exchange)]))
    else
      extension
    end
  end
  message = hello.encode
  server_context = TlsHarness.server_context
  server_context.list_of_groups = [SECP384R1]
  begin
    TLS::Socket::Server.new(TlsHarness::ScriptedIO.new(Bytes[22, 3, 1, (message.size >> 8).to_u8, (message.size & 0xFF).to_u8] + message), server_context)
    raise "the server finished a handshake from a script that holds only a ClientHello"
  rescue IO::EOFError
    nil
  rescue error : TLS::Error
    error.alert_description
  end
end

# What a client that sent a secp384r1 share does with a ServerHello whose
# share is *key_exchange*: nil when it took the share (it then reads past
# the end of the script), or the alert it ends the handshake with.
private def client_alert_for_server_share(key_exchange : Bytes) : TLS::AlertDescription?
  server_hello = Messages::ServerHello.new(Random::Secure.random_bytes(32), Bytes.empty, TLS::CipherSuite::TLS_AES_128_GCM_SHA256.value, [
    Messages::Extension.new(TLS::ExtensionType::KeyShare.value, ExtensionCodec.encode_server_key_share(ExtensionCodec::KeyShareEntry.new(SECP384R1.value, key_exchange))),
    Messages::Extension.new(TLS::ExtensionType::SupportedVersions.value, ExtensionCodec.encode_selected_version(TLS::ProtocolVersion::TLS_1_3)),
  ]).encode
  record = Bytes[22, 3, 3, (server_hello.size >> 8).to_u8, (server_hello.size & 0xFF).to_u8] + server_hello
  client_context = TlsHarness.client_context
  client_context.is_middlebox_compatible = false
  client_context.list_of_key_share_groups = [SECP384R1]
  begin
    TLS::Socket::Client.new(TlsHarness::ScriptedIO.new(record), client_context, hostname: "localhost")
    raise "the client finished a handshake from a script that holds only a ServerHello"
  rescue IO::EOFError
    nil
  rescue error : TLS::Error
    error.alert_description
  end
end

# The shares of 97 bytes that are not a P-384 point a peer may send, each
# with what makes it so.
private def list_of_refused_full_size_shares : Array({String, Bytes})
  share = valid_share
  off_curve = share.dup
  off_curve[96] ^= 1_u8
  # (0, 0), which some libraries use to write the point at infinity.
  zero_point = Bytes.new(97)
  zero_point[0] = 0x04_u8
  x_equal_to_p = share.dup
  P384::Arithmetic::FIELD_PRIME.copy_to(x_equal_to_p + 1)
  y_equal_to_p = share.dup
  P384::Arithmetic::FIELD_PRIME.copy_to(y_equal_to_p + 49)
  hybrid_form = share.dup
  hybrid_form[0] = 0x06_u8 | (share[96] & 1_u8)
  compressed_prefix = share.dup
  compressed_prefix[0] = 0x02_u8 | (share[96] & 1_u8)
  [
    {"off the curve (Y altered)", off_curve},
    {"the point at infinity written as (0, 0)", zero_point},
    {"X equal to p", x_equal_to_p},
    {"Y equal to p", y_equal_to_p},
    {"X9.62's hybrid form (0x06/0x07)", hybrid_form},
    {"a compressed prefix on 97 bytes", compressed_prefix},
  ]
end

# A name of *bytesize* bytes made of 63-character labels, as DNS writes
# them, and a shorter last label.
private def dns_name_of(bytesize : Int32) : String
  String.build do |io|
    remaining = bytesize
    while remaining > 64
      io << "a" * 63 << '.'
      remaining -= 64
    end
    io << "b" * remaining
  end
end

# The next *count* entries of *logs*, each a warning, sorted, and no more.
private def warning_messages(logs : Log::EntriesChecker, count : Int32) : Array(String)
  list_of_messages = [] of String
  count.times do
    logs.next("a warning") do |entry|
      list_of_messages << entry.message
      entry.severity.warn?
    end
  end
  logs.empty
  list_of_messages.sort
end

describe "Beryl::TLS secp384r1" do
  context "defaults" do
    it "lists secp384r1 last in supported_groups and sends no share for it" do
      TLS::Context::Client.new.list_of_groups.last.should eq(SECP384R1)
      TLS::Context::Server.new.list_of_groups.last.should eq(SECP384R1)
      TLS::Context::Client.new.list_of_key_share_groups.should eq([HYBRID, TLS::NamedGroup::X25519])
      SECP384R1.supported?.should be_true
      SECP384R1.post_quantum?.should be_false
      TLS::KeyExchange.generate(SECP384R1, TLS::HandshakeRandomness.new).public_key_bytes.size.should eq(97)
    end

    it "still negotiates X25519MLKEM768 between two default ends, in one ClientHello" do
      result = run_handshake(TlsHarness.server_context, TlsHarness.client_context)
      result.client_group.should eq(HYBRID)
      result.server_group.should eq(HYBRID)
      result.list_of_client_hellos.size.should eq(1)
    end
  end

  context "a server that takes secp384r1 alone" do
    it "gets it from the default client through a HelloRetryRequest" do
      server_context = TlsHarness.server_context
      server_context.list_of_groups = [SECP384R1]
      result = run_handshake(server_context, TlsHarness.client_context)
      result.client_group.should eq(SECP384R1)
      result.server_group.should eq(SECP384R1)
      first_hello, second_hello = result.list_of_client_hellos
      result.list_of_client_hellos.size.should eq(2)
      shares_of(first_hello).map(&.group_value).should eq([HYBRID.value, TLS::NamedGroup::X25519.value])
      second_shares = shares_of(second_hello)
      second_shares.map(&.group_value).should eq([SECP384R1.value])
      second_shares.first.key_exchange.size.should eq(97)
      second_shares.first.key_exchange[0].should eq(0x04)
    end

    it "gets it through a HelloRetryRequest without GREASE or middlebox compatibility mode, with each certificate kind" do
      {TestCertificateAuthority::KeyKind::P256, TestCertificateAuthority::KeyKind::Ed25519}.each do |key_kind|
        server_context = TlsHarness.server_context(key_kind)
        server_context.list_of_groups = [SECP384R1]
        client_context = TlsHarness.client_context
        client_context.is_sending_grease = false
        client_context.is_middlebox_compatible = false
        result = run_handshake(server_context, client_context)
        result.client_group.should eq(SECP384R1)
        result.list_of_client_hellos.size.should eq(2)
      end
    end

    it "resumes a session over secp384r1 with a fresh exchange" do
      server_context = TlsHarness.server_context
      server_context.list_of_groups = [SECP384R1]
      client_context = TlsHarness.client_context
      run_handshake(server_context, client_context).client_group.should eq(SECP384R1)
      TlsHarness.connect(server_context, client_context) do |client, server|
        raise client if client.is_a?(Exception)
        raise server if server.is_a?(Exception)
        client.resumed?.should be_true
        client.group.should eq(SECP384R1)
      end
    end

    it "refuses a client that does not list secp384r1 (handshake_failure)" do
      server_context = TlsHarness.server_context
      server_context.list_of_groups = [SECP384R1]
      client_context = TlsHarness.client_context
      client_context.list_of_groups = [HYBRID, TLS::NamedGroup::X25519, TLS::NamedGroup::Secp256r1]
      TlsHarness.connect(server_context, client_context) do |client, server|
        client.should be_a(TLS::Error)
        server.should be_a(TLS::Error)
        server.as(TLS::Error).alert_description.should eq(TLS::AlertDescription::HandshakeFailure)
      end
    end
  end

  context "a client that sends a secp384r1 share alone" do
    it "gets secp384r1 from the default server in one ClientHello" do
      client_context = TlsHarness.client_context
      client_context.list_of_groups = [SECP384R1]
      client_context.list_of_key_share_groups = [SECP384R1]
      result = run_handshake(TlsHarness.server_context, client_context)
      result.client_group.should eq(SECP384R1)
      result.server_group.should eq(SECP384R1)
      result.list_of_client_hellos.size.should eq(1)
    end
  end

  context "the log line for a connection without the hybrid post-quantum exchange" do
    it "goes to Beryl::TLS::Log, whose source is beryl.tls" do
      Beryl::TLS::Log.source.should eq("beryl.tls")
    end

    it "is written once by each end that falls back to secp384r1" do
      server_context = TlsHarness.server_context
      server_context.list_of_groups = [SECP384R1]
      Log.capture("beryl.tls", :warn) do |logs|
        run_handshake(server_context, TlsHarness.client_context).client_group.should eq(SECP384R1)
        warning_messages(logs, 2).should eq([
          "TLS client connection to localhost negotiated Secp384r1, not the hybrid post-quantum key exchange " \
          "X25519MLKEM768: traffic recorded now is open to a future quantum computer",
          "TLS server connection for localhost negotiated Secp384r1, not the hybrid post-quantum key exchange " \
          "X25519MLKEM768: traffic recorded now is open to a future quantum computer",
        ])
      end
    end

    it "is written for X25519 alone too" do
      server_context = TlsHarness.server_context
      server_context.list_of_groups = [TLS::NamedGroup::X25519]
      Log.capture("beryl.tls", :warn) do |logs|
        run_handshake(server_context, TlsHarness.client_context).client_group.should eq(TLS::NamedGroup::X25519)
        warning_messages(logs, 2).all?(&.includes?("negotiated X25519, not the hybrid post-quantum")).should be_true
      end
    end

    it "repeats a server name of 253 bytes whole and cuts one of 254 bytes at 253, on both ends" do
      {253, 254, 255}.each do |bytesize|
        name = dns_name_of(bytesize)
        name.bytesize.should eq(bytesize)
        shown = bytesize <= 253 ? name : name.byte_slice(0, 253) + "..."
        server_context = TlsHarness.server_context
        server_context.list_of_groups = [SECP384R1]
        client_context = TlsHarness.client_context
        client_context.verify_mode = TLS::VerifyMode::None
        Log.capture("beryl.tls", :warn) do |logs|
          TlsHarness.connect(server_context, client_context, hostname: name) do |client, server|
            raise client if client.is_a?(Exception)
            raise server if server.is_a?(Exception)
          end
          warning_messages(logs, 2).should eq([
            "TLS client connection to #{shown} negotiated Secp384r1, not the hybrid post-quantum key exchange " \
            "X25519MLKEM768: traffic recorded now is open to a future quantum computer",
            "TLS server connection for #{shown} negotiated Secp384r1, not the hybrid post-quantum key exchange " \
            "X25519MLKEM768: traffic recorded now is open to a future quantum computer",
          ])
        end
      end
      TLS::Socket.server_name_for_log("a" * 253).should eq("a" * 253)
      TLS::Socket.server_name_for_log("a" * 254).should eq("a" * 253 + "...")
      # A client other than Beryl can send far more; the line stays at 256 bytes.
      TLS::Socket.server_name_for_log("a" * 40_000).bytesize.should eq(256)
    end

    it "keeps empty and 1-byte server names whole and cuts multi-byte UTF-8 names at a character boundary" do
      TLS::Socket.server_name_for_log("").should eq("")
      TLS::Socket.server_name_for_log("a").should eq("a")

      # A 2-byte UTF-8 character straddling byte 253 steps back to byte 252.
      two_byte = TLS::Socket.server_name_for_log("é" * 127)
      two_byte.valid_encoding?.should be_true
      two_byte.should eq("é" * 126 + "...")

      # A 3-byte UTF-8 character straddling byte 253 steps back to byte 251.
      three_byte = TLS::Socket.server_name_for_log("a" * 251 + "€")
      three_byte.valid_encoding?.should be_true
      three_byte.should eq("a" * 251 + "...")

      # A 4-byte UTF-8 character straddling byte 253 steps back to byte 250.
      four_byte = TLS::Socket.server_name_for_log("a" * 250 + "😀")
      four_byte.valid_encoding?.should be_true
      four_byte.should eq("a" * 250 + "...")

      # A multi-byte UTF-8 character ending at byte 253 stays whole.
      exact_boundary = TLS::Socket.server_name_for_log("a" * 251 + "é" + "b")
      exact_boundary.valid_encoding?.should be_true
      exact_boundary.should eq("a" * 251 + "é" + "...")
    end

    it "names a missing server name on both ends when the client sends no SNI" do
      server_context = TlsHarness.server_context
      server_context.list_of_groups = [SECP384R1]
      client_context = TlsHarness.client_context
      client_context.verify_mode = TLS::VerifyMode::None
      Log.capture("beryl.tls", :warn) do |logs|
        TlsHarness.connect(server_context, client_context, hostname: nil) do |client, server|
          raise client if client.is_a?(Exception)
          raise server if server.is_a?(Exception)
          client.group.should eq(SECP384R1)
          server.group.should eq(SECP384R1)
        end
        warning_messages(logs, 2).should eq([
          "TLS client connection to a server it did not name negotiated Secp384r1, not the hybrid post-quantum key exchange " \
          "X25519MLKEM768: traffic recorded now is open to a future quantum computer",
          "TLS server connection for a client that sent no server name negotiated Secp384r1, not the hybrid post-quantum key exchange " \
          "X25519MLKEM768: traffic recorded now is open to a future quantum computer",
        ])
      end
    end

    it "is not written for X25519MLKEM768 or MLKEM1024" do
      Log.capture("beryl.tls", :debug) do |logs|
        run_handshake(TlsHarness.server_context, TlsHarness.client_context).client_group.should eq(HYBRID)
        server_context = TlsHarness.server_context
        server_context.list_of_groups = [TLS::NamedGroup::MLKEM1024]
        client_context = TlsHarness.client_context
        client_context.list_of_groups = [TLS::NamedGroup::MLKEM1024]
        client_context.list_of_key_share_groups = [TLS::NamedGroup::MLKEM1024]
        run_handshake(server_context, client_context).client_group.should eq(TLS::NamedGroup::MLKEM1024)
        logs.empty
      end
    end
  end

  context "the size of a share (illegal_parameter outside 97 bytes)" do
    it "is taken by the server at 97 bytes and refused at 96 and 98" do
      share = valid_share
      server_alert_for_client_share(share).should be_nil
      server_alert_for_client_share(share[0, 96]).should eq(TLS::AlertDescription::IllegalParameter)
      server_alert_for_client_share(share + Bytes[0]).should eq(TLS::AlertDescription::IllegalParameter)
    end

    it "is taken by the client at 97 bytes and refused at 96 and 98" do
      share = valid_share
      client_alert_for_server_share(share).should be_nil
      client_alert_for_server_share(share[0, 96]).should eq(TLS::AlertDescription::IllegalParameter)
      client_alert_for_server_share(share + Bytes[0]).should eq(TLS::AlertDescription::IllegalParameter)
    end

    it "refuses the compressed form (49 bytes) and the 1-byte point at infinity on both sides" do
      compressed = P384::PrivateKey.generate.public_key.to_compressed
      compressed.size.should eq(49)
      {compressed, Bytes[0x00]}.each do |share|
        server_alert_for_client_share(share).should eq(TLS::AlertDescription::IllegalParameter)
        client_alert_for_server_share(share).should eq(TLS::AlertDescription::IllegalParameter)
      end
    end
  end

  context "a 97-byte share that is not a point of the curve (illegal_parameter)" do
    it "is refused by the server" do
      list_of_refused_full_size_shares.each do |description, share|
        share.size.should eq(97)
        alert = server_alert_for_client_share(share)
        fail "the server answered #{description} with #{alert.inspect}" unless alert == TLS::AlertDescription::IllegalParameter
      end
    end

    it "is refused by the client" do
      list_of_refused_full_size_shares.each do |description, share|
        alert = client_alert_for_server_share(share)
        fail "the client answered #{description} with #{alert.inspect}" unless alert == TLS::AlertDescription::IllegalParameter
      end
    end
  end

  describe "#shared_secret" do
    it "takes every valid uncompressed point in Wycheproof ecdh_secp384r1_ecpoint_test.json with the published secret and refuses every other case with illegal_parameter" do
      test_file = Wycheproof::TestFile(Wycheproof::KeyAgreementTestGroup).from_json(VectorFile.read("wycheproof/ecdh_secp384r1_ecpoint_test.json"))
      taken = 0
      refused = 0
      test_file.list_of_test_groups.each do |test_group|
        test_group.list_of_tests.each do |test|
          private_bytes = CavpEcdsaFile.fixed_width(test.private_key, 48) || raise "tcId #{test.test_case_id}: a private key longer than 48 bytes"
          exchange = TLS::Secp384r1Exchange.new(P384::PrivateKey.new(private_bytes))
          peer = test.public_key.hexbytes
          is_uncompressed_point = peer.size == 97 && peer[0] == 0x04
          if test.result != "invalid" && is_uncompressed_point
            exchange.shared_secret(peer).should eq(test.shared.hexbytes)
            taken += 1
          else
            error = expect_raises(TLS::Error) { exchange.shared_secret(peer) }
            error.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
            refused += 1
          end
          exchange.wipe
        end
      end
      (taken + refused).should eq(test_file.number_of_tests)
      taken.should be > 700
      refused.should be > 15
    end
  end

  context "wiping" do
    it "zeroes the P-384 key of an exchange" do
      private_key = P384::PrivateKey.generate
      TLS::Secp384r1Exchange.new(private_key).wipe
      private_key.to_slice.all?(&.zero?).should be_true
    end
  end
end
