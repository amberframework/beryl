require "../../spec_helper"
require "http/server"
require "http/client/response"

private alias TLS = Beryl::TLS
private alias KeyKind = TestCertificateAuthority::KeyKind

private def exchange_data(client : TLS::Socket::Client, server : TLS::Socket::Server) : Nil
  client.print "ping from the client\n"
  client.flush
  server.gets.should eq("ping from the client")
  server.print "pong from the server\n"
  server.flush
  client.gets.should eq("pong from the server")
end

private def expect_connected(client, server) : {TLS::Socket::Client, TLS::Socket::Server}
  raise client if client.is_a?(Exception)
  raise server if server.is_a?(Exception)
  {client, server}
end

# A loopback `TCPServer` that keeps the last `TCPSocket` it accepted, so a
# spec can read the options `TLS::Server` set on it.
private class RecordingTCPServer
  include Socket::Server

  @tcp_server = TCPServer.new("127.0.0.1", 0)
  @last_accepted : TCPSocket? = nil

  def accept : TCPSocket
    accept? || raise IO::Error.new("the recording server is closed")
  end

  def accept? : TCPSocket?
    if socket = @tcp_server.accept?
      @last_accepted = socket
    end
    socket
  end

  def last_accepted : TCPSocket
    @last_accepted || raise "the recording server has accepted nothing"
  end

  def local_address : Socket::IPAddress
    @tcp_server.local_address
  end

  def close : Nil
    @tcp_server.close
  end
end

# Wraps an IO and keeps a copy of every byte read through it.
private class RecordingIO < IO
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
end

# Wraps an IO and keeps each write it is given, as one entry per write.
private class WriteCountingIO < IO
  getter list_of_writes = [] of Bytes

  def initialize(@io : IO)
  end

  def read(slice : Bytes) : Int32
    @io.read(slice)
  end

  def write(slice : Bytes) : Nil
    @list_of_writes << slice.dup
    @io.write(slice)
  end

  def flush : Nil
    @io.flush
  end

  def close : Nil
    @io.close
  end
end

# The content type of each record in *bytes*.
private def list_of_record_types(bytes : Bytes) : Array(UInt8)
  list = [] of UInt8
  offset = 0
  while offset + 5 <= bytes.size
    list << bytes[offset]
    offset += 5 + ((bytes[offset + 3].to_i << 8) | bytes[offset + 4].to_i)
  end
  list
end

describe "Beryl::TLS handshakes over a socket pair" do
  TLS::CipherSuite.each do |suite|
    TLS::NamedGroup.each do |group|
      next unless TLS::NamedGroup.supported_value?(group.value)
      KeyKind.each do |key_kind|
        it "completes with #{suite}, #{group} and a #{key_kind} certificate, and carries data both ways" do
          server_context = TlsHarness.server_context(key_kind)
          server_context.list_of_cipher_suites = [suite]
          server_context.list_of_groups = [group]
          client_context = TlsHarness.client_context
          # A group outside the defaults (MLKEM1024) is listed as well as shared.
          client_context.list_of_groups |= [group]
          client_context.list_of_key_share_groups = [group]
          # So is a signature scheme outside the defaults (ML-DSA).
          client_context.list_of_signature_schemes |= server_context.certified_key.list_of_signature_schemes
          TlsHarness.connect(server_context, client_context) do |client_result, server_result|
            client, server = expect_connected(client_result, server_result)
            client.cipher.should eq(suite.to_s)
            server.cipher.should eq(suite.to_s)
            client.group.should eq(group)
            client.tls_version.should eq("TLSv1.3")
            client.peer_certificate.should eq(server_context.certified_key.list_of_certificates.first)
            exchange_data(client, server)
          end
        end
      end
    end
  end

  it "answers a HelloRetryRequest when the server wants another group" do
    server_context = TlsHarness.server_context
    server_context.list_of_groups = [TLS::NamedGroup::Secp256r1]
    TlsHarness.connect(server_context, TlsHarness.client_context) do |client_result, server_result|
      client, server = expect_connected(client_result, server_result)
      client.group.should eq(TLS::NamedGroup::Secp256r1)
      exchange_data(client, server)
    end
  end

  it "answers a HelloRetryRequest without middlebox compatibility mode or GREASE" do
    server_context = TlsHarness.server_context
    server_context.list_of_groups = [TLS::NamedGroup::Secp256r1]
    client_context = TlsHarness.client_context
    client_context.is_middlebox_compatible = false
    client_context.is_sending_grease = false
    TlsHarness.connect(server_context, client_context) do |client_result, server_result|
      client, server = expect_connected(client_result, server_result)
      exchange_data(client, server)
    end
  end

  it "negotiates ALPN by the server's preference" do
    server_context = TlsHarness.server_context
    server_context.alpn_protocols = ["h2", "http/1.1"]
    client_context = TlsHarness.client_context
    client_context.alpn_protocols = ["http/1.1", "h2"]
    TlsHarness.connect(server_context, client_context) do |client_result, server_result|
      client, server = expect_connected(client_result, server_result)
      client.alpn_protocol.should eq("h2")
      server.alpn_protocol.should eq("h2")
    end
  end

  it "refuses a handshake with no ALPN protocol in common (no_application_protocol)" do
    server_context = TlsHarness.server_context
    server_context.alpn_protocol = "h2"
    client_context = TlsHarness.client_context
    client_context.alpn_protocol = "http/1.1"
    TlsHarness.connect(server_context, client_context) do |client_result, server_result|
      server_result.as(TLS::Error).alert_description.should eq(TLS::AlertDescription::NoApplicationProtocol)
      client_result.as(TLS::PeerAlert).alert_description.should eq(TLS::AlertDescription::NoApplicationProtocol)
    end
  end

  it "refuses a handshake with no cipher suite in common (handshake_failure)" do
    server_context = TlsHarness.server_context
    server_context.list_of_cipher_suites = [TLS::CipherSuite::TLS_AES_256_GCM_SHA384]
    client_context = TlsHarness.client_context
    client_context.list_of_cipher_suites = [TLS::CipherSuite::TLS_AES_128_GCM_SHA256]
    TlsHarness.connect(server_context, client_context) do |client_result, server_result|
      server_result.as(TLS::Error).alert_description.should eq(TLS::AlertDescription::HandshakeFailure)
      client_result.as(TLS::PeerAlert).alert_description.should eq(TLS::AlertDescription::HandshakeFailure)
    end
  end

  context "certificate verification" do
    it "accepts the server's IP address when the client connects by address" do
      TlsHarness.connect(TlsHarness.server_context, TlsHarness.client_context, hostname: "127.0.0.1") do |client_result, server_result|
        expect_connected(client_result, server_result)
      end
    end

    it "refuses a certificate for another name (bad_certificate)" do
      TlsHarness.connect(TlsHarness.server_context, TlsHarness.client_context, hostname: "example.com") do |client_result, server_result|
        client_result.as(TLS::CertificateRejected).alert_description.should eq(TLS::AlertDescription::BadCertificate)
        server_result.as(TLS::PeerAlert).alert_description.should eq(TLS::AlertDescription::BadCertificate)
      end
    end

    it "refuses a leaf whose key usage leaves out digitalSignature, even without verification (bad_certificate)" do
      server_context = TLS::Context::Server.new
      # keyEncipherment alone.
      server_context.certified_key = TlsHarness.authority.issue(key_usage: Bytes[5, 0x20])
      TlsHarness.connect(server_context, TLS::Context::Client.insecure) do |client_result, server_result|
        client_result.as(TLS::Error).alert_description.should eq(TLS::AlertDescription::BadCertificate)
        server_result.as(TLS::PeerAlert).alert_description.should eq(TLS::AlertDescription::BadCertificate)
      end
    end

    it "writes each flight, and each flushed reply, to the socket in one write" do
      client_io, server_io = UNIXSocket.pair
      server_writes = WriteCountingIO.new(server_io)
      client_writes = WriteCountingIO.new(client_io)
      server_channel = Channel(TLS::Socket::Server | Exception).new(1)
      spawn do
        server_channel.send(TLS::Socket::Server.new(server_writes, TlsHarness.server_context, sync_close: true))
      rescue error
        server_channel.send(error)
      end
      client = TLS::Socket::Client.new(client_writes, TlsHarness.client_context, sync_close: true, hostname: "localhost")
      server_result = server_channel.receive
      raise server_result if server_result.is_a?(Exception)
      server = server_result
      # The flight is sent and the ClientHello read: no buffer is kept for them.
      server.buffer_bytesizes.values.all?(0).should be_true
      exchange_data(client, server)

      list_of_server_writes = server_writes.list_of_writes.map { |bytes| list_of_record_types(bytes) }
      # ServerHello, the compatibility change_cipher_spec and the protected
      # EncryptedExtensions, Certificate, CertificateVerify and Finished;
      # then the session tickets; then the reply.
      list_of_server_writes.size.should eq(3)
      list_of_server_writes[0].should eq([22_u8, 20_u8, 23_u8, 23_u8, 23_u8, 23_u8])
      list_of_server_writes[1].all?(23_u8).should be_true
      list_of_server_writes[2].should eq([23_u8])
      # ClientHello; then change_cipher_spec and Finished; then the request.
      client_writes.list_of_writes.map { |bytes| list_of_record_types(bytes) }.should eq([[22_u8], [20_u8, 23_u8], [23_u8]])
      client.close
      server.close
    end

    it "sends its compatibility change_cipher_spec before an alert it raises while reading the server's flight" do
      client_io, server_io = UNIXSocket.pair
      recording = RecordingIO.new(server_io)
      server_done = Channel(Nil).new(1)
      spawn do
        TLS::Socket::Server.new(recording, TlsHarness.server_context, sync_close: true)
      rescue TLS::Error
      ensure
        server_done.send(nil)
      end
      expect_raises(TLS::CertificateRejected) do
        TLS::Socket::Client.new(client_io, TlsHarness.client_context, sync_close: true, hostname: "example.com")
      end
      server_done.receive
      # ClientHello, change_cipher_spec, then the protected alert.
      list_of_record_types(recording.received.to_slice).should eq([22_u8, 20_u8, 23_u8])
    end

    it "refuses a chain to a root the client does not trust (unknown_ca)" do
      client_context = TLS::Context::Client.new
      client_context.trust_store = TestCertificateAuthority::Authority.new("Another Root").trust_store
      TlsHarness.connect(TlsHarness.server_context, client_context) do |client_result, _|
        client_result.as(TLS::CertificateRejected).alert_description.should eq(TLS::AlertDescription::UnknownCa)
      end
    end

    it "refuses an expired certificate (certificate_expired)" do
      server_context = TLS::Context::Server.new
      server_context.certified_key = TlsHarness.authority.issue(not_before: Time.utc - 30.days, not_after: Time.utc - 1.day)
      TlsHarness.connect(server_context, TlsHarness.client_context) do |client_result, _|
        client_result.as(TLS::CertificateRejected).alert_description.should eq(TLS::AlertDescription::CertificateExpired)
      end
    end

    it "with verify_mode None accepts an untrusted chain but still checks the CertificateVerify" do
      TlsHarness.connect(TlsHarness.server_context, TLS::Context::Client.insecure, hostname: "example.com") do |client_result, server_result|
        expect_connected(client_result, server_result)
      end
    end

    it "refuses a CertificateVerify that does not verify (decrypt_error)" do
      server_context = TlsHarness.server_context
      other_key = TlsHarness.authority.issue
      # The chain of one key, the private key of another.
      server_context.certified_key = TLS::CertifiedKey.new(server_context.certified_key.list_of_certificates, other_key.private_key)
      TlsHarness.connect(server_context, TlsHarness.client_context) do |client_result, server_result|
        client_result.as(TLS::Error).alert_description.should eq(TLS::AlertDescription::DecryptError)
        server_result.as(TLS::PeerAlert).alert_description.should eq(TLS::AlertDescription::DecryptError)
      end
    end
  end

  context "session resumption" do
    it "resumes with a ticket, then again after a HelloRetryRequest, with a fresh key exchange each time" do
      server_context = TlsHarness.server_context
      client_context = TlsHarness.client_context
      TlsHarness.connect(server_context, client_context) do |client_result, server_result|
        client, server = expect_connected(client_result, server_result)
        client.resumed?.should be_false
        exchange_data(client, server)
      end
      client_context.session_cache.size.should eq(1)

      TlsHarness.connect(server_context, client_context) do |client_result, server_result|
        client, server = expect_connected(client_result, server_result)
        client.resumed?.should be_true
        server.resumed?.should be_true
        client.peer_certificate.should be_nil
        exchange_data(client, server)
      end

      server_context.list_of_groups = [TLS::NamedGroup::Secp256r1]
      TlsHarness.connect(server_context, client_context) do |client_result, server_result|
        client, server = expect_connected(client_result, server_result)
        client.resumed?.should be_true
        client.group.should eq(TLS::NamedGroup::Secp256r1)
        exchange_data(client, server)
      end
    end

    it "falls back to a full handshake for a ticket another server sealed" do
      client_context = TlsHarness.client_context
      TlsHarness.connect(TlsHarness.server_context, client_context) do |client_result, server_result|
        exchange_data(*expect_connected(client_result, server_result))
      end
      TlsHarness.connect(TlsHarness.server_context, client_context) do |client_result, server_result|
        client, server = expect_connected(client_result, server_result)
        client.resumed?.should be_false
        exchange_data(client, server)
      end
    end

    it "never resumes a ticket under another server name" do
      server_context = TlsHarness.server_context
      client_context = TlsHarness.client_context
      TlsHarness.connect(server_context, client_context) do |client_result, server_result|
        exchange_data(*expect_connected(client_result, server_result))
      end
      TlsHarness.connect(server_context, client_context, hostname: "127.0.0.1") do |client_result, server_result|
        client, _ = expect_connected(client_result, server_result)
        client.resumed?.should be_false
      end
    end
  end

  context "after the handshake" do
    it "updates keys both ways on request (KeyUpdate)" do
      TlsHarness.connect(TlsHarness.server_context, TlsHarness.client_context) do |client_result, server_result|
        client, server = expect_connected(client_result, server_result)
        exchange_data(client, server)
        client.update_keys(request_peer_update: true)
        exchange_data(client, server)
        server.update_keys
        exchange_data(client, server)
      end
    end

    it "answers several requested KeyUpdates with one, sent before its next data" do
      client_context = TlsHarness.client_context
      # More than one KeyUpdate from the server would exceed this limit.
      client_context.limits = TLS::Limits.new(largest_key_update_count_per_minute: 1)
      TlsHarness.connect(TlsHarness.server_context, client_context) do |client_result, server_result|
        client, server = expect_connected(client_result, server_result)
        3.times { client.update_keys(request_peer_update: true) }
        exchange_data(client, server)
        exchange_data(client, server)
      end
    end

    it "refuses more than 32 KeyUpdates in a minute" do
      TlsHarness.connect(TlsHarness.server_context, TlsHarness.client_context) do |client_result, server_result|
        client, server = expect_connected(client_result, server_result)
        33.times { client.update_keys }
        client.print "x"
        client.flush
        error = expect_raises(TLS::Error) { server.read_byte }
        error.alert_description.should eq(TLS::AlertDescription::UnexpectedMessage)
      end
    end

    it "reads the end of the stream at close_notify" do
      TlsHarness.connect(TlsHarness.server_context, TlsHarness.client_context) do |client_result, server_result|
        client, server = expect_connected(client_result, server_result)
        server.print "last words"
        server.close
        client.gets_to_end.should eq("last words")
      end
    end

    describe "#close_write" do
      it "sends the end of the stream and keeps reading what the peer still sends" do
        TlsHarness.connect(TlsHarness.server_context, TlsHarness.client_context) do |client_result, server_result|
          client, server = expect_connected(client_result, server_result)
          server.print "last words"
          server.close_write
          server.write_closed?.should be_true
          server.closed?.should be_false

          # The peer reads every record, then the end of the stream, and
          # its own writes still reach this side.
          client.gets_to_end.should eq("last words")
          client.print "late frame from the client"
          client.close
          server.gets_to_end.should eq("late frame from the client")
          server.close
          server.closed?.should be_true
        end
      end

      it "refuses writes after it and does nothing when called again" do
        TlsHarness.connect(TlsHarness.server_context, TlsHarness.client_context) do |client_result, server_result|
          client, server = expect_connected(client_result, server_result)
          server.close_write
          server.close_write
          expect_raises(IO::Error, "the write side was closed") { server.print "x" }
          expect_raises(IO::Error, "the write side was closed") { server.write(Bytes.new(20_000)) }
          client.gets_to_end.should eq("")
          client.close
          server.close
        end
      end

      it "refuses a KeyUpdate after it" do
        TlsHarness.connect(TlsHarness.server_context, TlsHarness.client_context) do |client_result, server_result|
          client, server = expect_connected(client_result, server_result)
          server.close_write
          expect_raises(IO::Error, "the write side was closed") { server.update_keys }
          server.sent_key_update_count.should eq 0
          client.gets_to_end.should eq("")
          client.close
          server.close
        end
      end

      it "sends close_notify and keeps reading over an IO that is not a socket" do
        client_read, server_write = IO.pipe
        server_read, client_write = IO.pipe
        client_io = IO::Stapled.new(client_read, client_write, sync_close: true)
        server_io = IO::Stapled.new(server_read, server_write, sync_close: true)
        server_result = Channel(TLS::Socket::Server | Exception).new(1)
        spawn(name: "close_write spec server") do
          server_result.send(TLS::Socket::Server.new(server_io, TlsHarness.server_context, sync_close: true))
        rescue error
          server_result.send(error)
        end
        client = TLS::Socket::Client.new(client_io, TlsHarness.client_context, sync_close: true, hostname: "localhost")
        server = server_result.receive
        raise server if server.is_a?(Exception)

        server.print "bye"
        server.close_write
        client.gets_to_end.should eq("bye")
        client.print "late"
        client.close
        server.gets_to_end.should eq("late")
        server.close
      end

      it "sends what was buffered before the end of the stream" do
        TlsHarness.connect(TlsHarness.server_context, TlsHarness.client_context) do |client_result, server_result|
          client, server = expect_connected(client_result, server_result)
          body = "a" * 100_000
          spawn(name: "close_write spec writer") do
            server.print body
            server.close_write
          end
          client.gets_to_end.should eq(body)
          client.close
          server.gets_to_end.should eq("")
          server.close
        end
      end
    end

    it "answers closed? after close, closes once, and refuses IO after it as a closed stream" do
      TlsHarness.connect(TlsHarness.server_context, TlsHarness.client_context) do |client_result, server_result|
        client, server = expect_connected(client_result, server_result)
        client.closed?.should be_false
        client.close
        client.closed?.should be_true
        client.close
        expect_raises(IO::Error, "Closed stream") { client.print "x"; client.flush }
        expect_raises(IO::Error, "Closed stream") { client.read_byte }
        server.gets_to_end.should eq("")
      end
    end

    it "exports the same keying material on both ends" do
      TlsHarness.connect(TlsHarness.server_context, TlsHarness.client_context) do |client_result, server_result|
        client, server = expect_connected(client_result, server_result)
        client.export_keying_material("EXPERIMENTAL beryl", "context".to_slice, 32)
          .should eq(server.export_keying_material("EXPERIMENTAL beryl", "context".to_slice, 32))
      end
    end

    it "keeps no handshake state and no IO::Buffered buffers once the handshake ends" do
      TlsHarness.connect(TlsHarness.server_context, TlsHarness.client_context) do |client_result, server_result|
        client, server = expect_connected(client_result, server_result)
        exchange_data(client, server)
        [client, server].each do |socket|
          socket.buffer_bytesizes[:handshake].should eq(0)
          # Reads come from the record's plaintext and writes gather in the
          # socket's own buffer, so IO::Buffered never allocates.
          socket.@in_buffer.null?.should be_true
          socket.@out_buffer.null?.should be_true
        end
        server_outcome = server.@outcome || fail "the server has no outcome"
        server_outcome.resumption_master_secret.all?(&.zero?).should be_true
        client_outcome = client.@outcome || fail "the client has no outcome"
        client_outcome.resumption_master_secret.all?(&.zero?).should be_false
      end
    end

    it "keeps small buffers for small records and grows them for a 16 KiB record" do
      TlsHarness.connect(TlsHarness.server_context, TlsHarness.client_context) do |client_result, server_result|
        client, server = expect_connected(client_result, server_result)
        exchange_data(client, server)
        client.buffer_bytesizes[:pending_plaintext].should be < 64
        client.buffer_bytesizes[:write_scratch].should be < 64
        server.buffer_bytesizes[:read_plaintext].should be < 64

        payload = Bytes.new(16_384) { |index| (index % 251).to_u8 }
        spawn do
          client.write(payload)
          client.flush
        end
        received = Bytes.new(payload.size)
        server.read_fully(received)
        received.should eq(payload)
        # A write of a whole record goes straight to the record layer.
        client.buffer_bytesizes[:pending_plaintext].should be < 64
        client.buffer_bytesizes[:write_scratch].should eq(TLS::RecordProtection::LARGEST_INNER_PLAINTEXT_BYTESIZE)
        server.buffer_bytesizes[:read].should be >= TLS::RecordProtection::HEADER_BYTESIZE + payload.size + 1 + 16
        server.buffer_bytesizes[:read].should be <= TLS::RecordLayer::LARGEST_RECORD_BYTESIZE
        server.buffer_bytesizes[:read_plaintext].should be >= payload.size + 1 + 16

        exchange_data(client, server)
      end
    end

    it "gathers small writes into one record until a flush" do
      TlsHarness.connect(TlsHarness.server_context, TlsHarness.client_context) do |client_result, server_result|
        client, server = expect_connected(client_result, server_result)
        protection = client.@record_layer.write_protection || fail "the client has no write protection"
        sequence_number = protection.sequence_number
        client << "one "
        client << "two "
        client.write_byte('3'.ord.to_u8)
        client.print "\n"
        protection.sequence_number.should eq(sequence_number)
        client.flush
        protection.sequence_number.should eq(sequence_number + 1)
        server.peek.should eq("one two 3\n".to_slice)
        server.gets.should eq("one two 3")

        client.flush_on_newline = true
        client.print "four\n"
        server.gets.should eq("four")
        client.read(Bytes.empty).should eq(0)
      end
    end

    it "carries a large write in several records" do
      TlsHarness.connect(TlsHarness.server_context, TlsHarness.client_context) do |client_result, server_result|
        client, server = expect_connected(client_result, server_result)
        payload = Bytes.new(100_000) { |index| (index % 251).to_u8 }
        spawn do
          client.write(payload)
          client.flush
        end
        received = Bytes.new(payload.size)
        server.read_fully(received)
        received.should eq(payload)
      end
    end
  end

  describe Beryl::TLS::Socket::Server do
    it "with accept: false runs the handshake on the first read" do
      client_io, server_io = UNIXSocket.pair
      server = TLS::Socket::Server.new(server_io, TlsHarness.server_context, sync_close: true, accept: false)
      spawn do
        client = TLS::Socket::Client.new(client_io, TlsHarness.client_context, sync_close: true, hostname: "localhost")
        client.print "lazy\n"
        client.flush
        client.gets
        client.close
      end
      server.gets.should eq("lazy")
      server.hostname.should eq("localhost")
      server.print "ok\n"
      server.flush
      server.close
    end

    it "closes a connection whose handshake passes the deadline" do
      client_io, server_io = UNIXSocket.pair
      server_context = TlsHarness.server_context
      server_context.limits = TLS::Limits.new(handshake_timeout: 200.milliseconds)
      started = Time.instant
      expect_raises(TLS::HandshakeTimeout) do
        TLS::Socket::Server.new(server_io, server_context, sync_close: true)
      end
      (Time.instant - started).should be < 5.seconds
      client_io.close
    end

    it "refuses data after the first ClientHello in its record when it asks for another group (unexpected_message)" do
      client_output = TlsHarness::ScriptedIO.new(Bytes.empty)
      expect_raises(IO::EOFError) do
        TLS::Socket::Client.new(client_output, TlsHarness.client_context, hostname: "localhost")
      end
      first_record = client_output.output.to_slice
      # The start of another handshake message in the same record.
      extra = Bytes[1, 0, 0]
      length = first_record.size - 5 + extra.size
      record = Bytes[22, 3, 1, (length >> 8).to_u8, (length & 0xFF).to_u8] + first_record[5..] + extra
      server_context = TlsHarness.server_context
      server_context.list_of_groups = [TLS::NamedGroup::Secp256r1]
      error = expect_raises(TLS::Error) { TLS::Socket::Server.new(TlsHarness::ScriptedIO.new(record), server_context) }
      error.alert_description.should eq(TLS::AlertDescription::UnexpectedMessage)
    end

    it "ends a handshake at its deadline even when the client trickles bytes" do
      client_io, server_io = UNIXSocket.pair
      server_context = TlsHarness.server_context
      server_context.limits = TLS::Limits.new(handshake_timeout: 300.milliseconds)
      spawn do
        20.times do
          client_io.write(Bytes[22])
          client_io.flush
          sleep 100.milliseconds
        end
      rescue IO::Error
      end
      started = Time.instant
      expect_raises(TLS::HandshakeTimeout) do
        TLS::Socket::Server.new(server_io, server_context, sync_close: true)
      end
      (Time.instant - started).should be < 1.5.seconds
      client_io.close
    end

    it "refuses a ClientHello whose legacy_version is SSL 3.0 or older (protocol_version)" do
      client_output = TlsHarness::ScriptedIO.new(Bytes.empty)
      expect_raises(IO::EOFError) do
        TLS::Socket::Client.new(client_output, TlsHarness.client_context, hostname: "localhost")
      end
      record = client_output.output.to_slice.dup
      # The ClientHello's legacy_version follows the record header and the
      # handshake header.
      record[9] = 0x03
      record[10] = 0x00
      error = expect_raises(TLS::Error) { TLS::Socket::Server.new(TlsHarness::ScriptedIO.new(record), TlsHarness.server_context) }
      error.alert_description.should eq(TLS::AlertDescription::ProtocolVersion)
    end

    it "refuses a client that offers none of its key's signature schemes before any ServerHello (handshake_failure)" do
      client_context = TlsHarness.client_context
      client_context.list_of_signature_schemes = [TLS::SignatureScheme::Ed25519]
      client_output = TlsHarness::ScriptedIO.new(Bytes.empty)
      expect_raises(IO::EOFError) do
        TLS::Socket::Client.new(client_output, client_context, hostname: "localhost")
      end
      server_io = TlsHarness::ScriptedIO.new(client_output.output.to_slice)
      error = expect_raises(TLS::Error) { TLS::Socket::Server.new(server_io, TlsHarness.server_context(KeyKind::P256)) }
      error.alert_description.should eq(TLS::AlertDescription::HandshakeFailure)
      server_io.output.to_slice.should eq(Bytes[21, 3, 3, 0, 2, 2, 40])
    end

    it "refuses a ClientHello without TLS 1.3 (protocol_version)" do
      client_hello = TLS::Messages::ClientHello.new(Bytes.new(32, 1), Bytes.empty, [0x1301_u16], [] of TLS::Messages::Extension).encode
      record = Bytes[22, 3, 1, 0, client_hello.size.to_u8] + client_hello
      io = TlsHarness::ScriptedIO.new(record)
      error = expect_raises(TLS::Error) { TLS::Socket::Server.new(io, TlsHarness.server_context) }
      error.alert_description.should eq(TLS::AlertDescription::ProtocolVersion)
      io.output.to_slice.should eq(Bytes[21, 3, 3, 0, 2, 2, 70])
    end
  end

  context "record_size_limit (RFC 8449)" do
    it "sends this end's own limit both ways and keeps every record within the peer's" do
      server_context = TlsHarness.server_context
      server_context.limits = TLS::Limits.new(record_size_limit: 256)
      client_context = TlsHarness.client_context
      client_context.limits = TLS::Limits.new(record_size_limit: 512)
      TlsHarness.connect(server_context, client_context) do |client_result, server_result|
        client, server = expect_connected(client_result, server_result)
        payload = "x" * 5_000
        client.print payload
        client.flush
        server.read_string(payload.bytesize).should eq(payload)
        server.print payload
        server.flush
        client.read_string(payload.bytesize).should eq(payload)
      end
    end

    it "refuses a limit outside 64 to 16,385" do
      expect_raises(ArgumentError) { TLS::Limits.new(record_size_limit: 63) }
      expect_raises(ArgumentError) { TLS::Limits.new(record_size_limit: 16_386) }
    end

    it "accepts a peer limit of 64 to 65,535 and refuses 63 (illegal_parameter)" do
      codec = TLS::Messages::ExtensionCodec
      codec.decode_record_size_limit(Bytes[0, 64]).should eq(64)
      codec.decode_record_size_limit(Bytes[0xFF, 0xFF]).should eq(65_535)
      error = expect_raises(TLS::Error, /\Aa record_size_limit of 63\z/) { codec.decode_record_size_limit(Bytes[0, 63]) }
      error.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
    end

    it "keeps every record within a peer limit of 64, the smallest" do
      server_context = TlsHarness.server_context
      server_context.limits = TLS::Limits.new(record_size_limit: 64)
      client_context = TlsHarness.client_context
      client_context.limits = TLS::Limits.new(record_size_limit: 64)
      TlsHarness.connect(server_context, client_context) do |client_result, server_result|
        client, server = expect_connected(client_result, server_result)
        # Each end refuses a record over its own limit with record_overflow.
        payload = "y" * 1_000
        client.print payload
        client.flush
        server.read_string(payload.bytesize).should eq(payload)
        server.print payload
        server.flush
        client.read_string(payload.bytesize).should eq(payload)
      end
    end
  end

  context "key and secret lifetime" do
    it "moves to a new sending key on its own before the per-key record limit" do
      client_context = TlsHarness.client_context
      client_context.limits = TLS::Limits.new(largest_record_count_per_key: 4_u64)
      TlsHarness.connect(TlsHarness.server_context, client_context) do |client_result, server_result|
        client, server = expect_connected(client_result, server_result)
        10.times { exchange_data(client, server) }
        client.sent_key_update_count.should be > 0
        server.sent_key_update_count.should eq(0)
      end
    end

    it "seals at most 4 records under one key with a limit of 4, and moves to the next key for the 5th" do
      client_context = TlsHarness.client_context
      client_context.limits = TLS::Limits.new(largest_record_count_per_key: 4_u64)
      TlsHarness.connect(TlsHarness.server_context, client_context) do |client_result, server_result|
        client, server = expect_connected(client_result, server_result)
        4.times { exchange_data(client, server) }
        client.sent_key_update_count.should eq(0)
        exchange_data(client, server)
        client.sent_key_update_count.should eq(1)
      end
    end

    it "seals one record per key with a limit of 1" do
      client_context = TlsHarness.client_context
      client_context.limits = TLS::Limits.new(largest_record_count_per_key: 1_u64)
      TlsHarness.connect(TlsHarness.server_context, client_context) do |client_result, server_result|
        client, server = expect_connected(client_result, server_result)
        exchange_data(client, server)
        client.sent_key_update_count.should eq(0)
        5.times do |index|
          exchange_data(client, server)
          client.sent_key_update_count.should eq(index + 1)
        end
      end
    end

    it "splits one long write across keys so no key seals more than its limit" do
      client_context = TlsHarness.client_context
      client_context.limits = TLS::Limits.new(largest_record_count_per_key: 4_u64)
      TlsHarness.connect(TlsHarness.server_context, client_context) do |client_result, server_result|
        client, server = expect_connected(client_result, server_result)
        # 10 records of 2^14 bytes: 4 under the first key, 4 under the second, 2 under the third.
        payload = Bytes.new(10 * 16_384) { |index| (index % 251).to_u8 }
        spawn do
          client.write(payload)
          client.flush
        end
        received = Bytes.new(payload.size)
        server.read_fully(received)
        received.should eq(payload)
        client.sent_key_update_count.should eq(2)
      end
    end

    it "refuses a per-key limit of 0" do
      expect_raises(ArgumentError, /\Aa key must seal at least one record\z/) { TLS::Limits.new(largest_record_count_per_key: 0_u64) }
    end

    it "wipes the exporter secret at close, so nothing more is exported" do
      TlsHarness.connect(TlsHarness.server_context, TlsHarness.client_context) do |client_result, server_result|
        client, server = expect_connected(client_result, server_result)
        client.export_keying_material("EXPORTER-spec", Bytes.empty, 32).size.should eq(32)
        client.close
        expect_raises(TLS::ConnectionClosed) { client.export_keying_material("EXPORTER-spec", Bytes.empty, 32) }
        server.close
      end
    end
  end

  context "session tickets after the security review" do
    it "never resumes a ticket whose issue time is in the future" do
      server_context = TlsHarness.server_context
      client_context = TlsHarness.client_context
      suite = TLS::CipherSuite::TLS_AES_128_GCM_SHA256
      pre_shared_key = Bytes.new(32, 9)
      issued_at = Time.utc.to_unix_ms + 3_600_000
      state = TLS::SealedSessionState.new(suite, pre_shared_key, issued_at, 7_200_u32, 0_u32, nil, "localhost")
      ticket = state.seal(server_context.ticket_key)
      client_context.session_cache.store(TLS::SessionTicket.new("localhost", suite, pre_shared_key, ticket, 0_u32,
        Time.instant, 2.hours, nil, client_context.certificate_verifier))
      TlsHarness.connect(server_context, client_context) do |client_result, server_result|
        client, server = expect_connected(client_result, server_result)
        client.resumed?.should be_false
        server.resumed?.should be_false
      end
    end

    it "never offers a ticket from an unverified connection to a context that verifies" do
      server_context = TlsHarness.server_context
      shared_cache = TLS::SessionCache.new
      insecure_context = TLS::Context::Client.insecure
      insecure_context.session_cache = shared_cache
      TlsHarness.connect(server_context, insecure_context) do |client_result, server_result|
        exchange_data(*expect_connected(client_result, server_result))
      end
      shared_cache.size.should eq(1)

      verifying_context = TlsHarness.client_context
      verifying_context.session_cache = shared_cache
      TlsHarness.connect(server_context, verifying_context) do |client_result, server_result|
        client, _ = expect_connected(client_result, server_result)
        client.resumed?.should be_false
        client.peer_certificate.should_not be_nil
      end
    end

    it "refuses a ticket count over the most a server sends" do
      context = TLS::Context::Server.new
      expect_raises(ArgumentError) { context.session_ticket_count = TLS::Context::Server::LARGEST_SESSION_TICKET_COUNT + 1 }
      expect_raises(ArgumentError) { context.session_ticket_count = -1 }
      context.session_ticket_count = 0
      context.session_tickets_enabled?.should be_false
    end
  end

  context "change_cipher_spec placement" do
    it "refuses a change_cipher_spec before the first ClientHello (unexpected_message)" do
      client_output = TlsHarness::ScriptedIO.new(Bytes.empty)
      expect_raises(IO::EOFError) do
        TLS::Socket::Client.new(client_output, TlsHarness.client_context, hostname: "localhost")
      end
      bytes = Bytes[20, 3, 3, 0, 1, 1] + client_output.output.to_slice
      error = expect_raises(TLS::Error) { TLS::Socket::Server.new(TlsHarness::ScriptedIO.new(bytes), TlsHarness.server_context) }
      error.alert_description.should eq(TLS::AlertDescription::UnexpectedMessage)
    end
  end

  describe Beryl::TLS::Server do
    it "accepts TLS connections from a TCP server" do
      tcp_server = TCPServer.new("127.0.0.1", 0)
      server = TLS::Server.new(tcp_server, TlsHarness.server_context)
      port = server.local_address.as(Socket::IPAddress).port
      spawn do
        if connection = server.accept?
          connection.puts(connection.gets)
          connection.close
        end
      end
      client = TLS::Socket::Client.new(TCPSocket.new("127.0.0.1", port), TlsHarness.client_context, sync_close: true, hostname: "localhost")
      client.puts "echo"
      client.flush
      client.gets.should eq("echo")
      client.close
      server.close
    end

    it "sets TCP_NODELAY on each accepted TCP socket" do
      tcp_server = RecordingTCPServer.new
      server = TLS::Server.new(tcp_server, TlsHarness.server_context)
      server.tcp_nodelay?.should be_true
      plain_client = TCPSocket.new("127.0.0.1", tcp_server.local_address.port)
      connection = server.accept
      tcp_server.last_accepted.tcp_nodelay?.should be_true
      connection.close
      plain_client.close
      server.close
    end

    it "leaves Nagle on for each accepted TCP socket when tcp_nodelay is off" do
      tcp_server = RecordingTCPServer.new
      server = TLS::Server.new(tcp_server, TlsHarness.server_context)
      server.tcp_nodelay = false
      plain_client = TCPSocket.new("127.0.0.1", tcp_server.local_address.port)
      connection = server.accept?.should_not be_nil
      tcp_server.last_accepted.tcp_nodelay?.should be_false
      connection.close
      plain_client.close
      server.close
    end

    it "raises a failed handshake from an accepted socket's read as ConnectionFailed, an IO::Error" do
      tcp_server = TCPServer.new("127.0.0.1", 0)
      server = TLS::Server.new(tcp_server, TlsHarness.server_context)
      port = server.local_address.as(Socket::IPAddress).port
      plain_client = TCPSocket.new("127.0.0.1", port)
      plain_client << "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n"
      plain_client.flush
      connection = server.accept
      error = expect_raises(TLS::ConnectionFailed) { connection.gets }
      error.should be_a(IO::Error)
      error.alert_description.should eq(TLS::AlertDescription::UnexpectedMessage)
      connection.close
      plain_client.close
      server.close
    end

    it "serves HTTP::Server over TLS with ALPN http/1.1, and keeps serving after a client whose handshake fails" do
      server_context = TlsHarness.server_context
      server_context.alpn_protocols = ["http/1.1"]
      tcp_server = TCPServer.new("127.0.0.1", 0)
      port = tcp_server.local_address.port
      http_server = HTTP::Server.new { |context| context.response.print "over beryl" }
      http_server.bind(TLS::Server.new(tcp_server, server_context))
      spawn { http_server.listen }

      bad_client = TCPSocket.new("127.0.0.1", port)
      bad_client << "GET / HTTP/1.1\r\n\r\n"
      bad_client.flush
      bad_client.close

      client_context = TlsHarness.client_context
      client_context.alpn_protocols = ["http/1.1"]
      client = TLS::Socket::Client.new(TCPSocket.new("127.0.0.1", port), client_context, sync_close: true, hostname: "localhost")
      client.alpn_protocol.should eq("http/1.1")
      client << "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
      client.flush
      response = HTTP::Client::Response.from_io(client)
      response.status_code.should eq(200)
      response.body.should eq("over beryl")
      client.close
      http_server.close
    end
  end

  describe "verification failure to alert mapping (RFC 8446 §6.2, CERT-45)" do
    it "maps every FailureReason to its RFC 8446 §6.2 alert description" do
      expected_by_reason = {
        Beryl::Certificates::FailureReason::MalformedLeaf             => TLS::AlertDescription::BadCertificate,
        Beryl::Certificates::FailureReason::LeafExpiredOrNotYetValid  => TLS::AlertDescription::CertificateExpired,
        Beryl::Certificates::FailureReason::LeafProfileViolation      => TLS::AlertDescription::BadCertificate,
        Beryl::Certificates::FailureReason::UsageNotAllowed           => TLS::AlertDescription::BadCertificate,
        Beryl::Certificates::FailureReason::NameMismatch              => TLS::AlertDescription::BadCertificate,
        Beryl::Certificates::FailureReason::NoTrustedPath             => TLS::AlertDescription::UnknownCa,
        Beryl::Certificates::FailureReason::BudgetExceeded            => TLS::AlertDescription::BadCertificate,
        Beryl::Certificates::FailureReason::Revoked                   => TLS::AlertDescription::CertificateRevoked,
        Beryl::Certificates::FailureReason::TooManyCertificates       => TLS::AlertDescription::BadCertificate,
        Beryl::Certificates::FailureReason::SignatureAlgorithmRefused => TLS::AlertDescription::BadCertificate,
      }
      expected_by_reason.keys.should eq(Beryl::Certificates::FailureReason.values)

      expected_by_reason.each do |reason, expected_alert|
        failure = Beryl::Certificates::VerificationFailed.new(reason, "test")
        TLS::CertificateVerifier.alert_for(failure).should eq(expected_alert)
      end
    end

    it "completes a handshake with a CRL revoking another serial and ends with certificate_revoked when the leaf serial is listed" do
      authority = TestCertificateAuthority::Authority.new("CRL Handshake Test Root")
      server_context = TLS::Context::Server.new
      server_context.certified_key = authority.issue
      leaf_serial = server_context.certified_key.list_of_certificates.first.serial_number

      other_serial = leaf_serial.dup
      other_serial[other_serial.size - 1] ^= 0x01_u8
      other_crl = build_signed_crl_for_handshake_spec(authority, [other_serial])

      # Valid: CRL lists a different serial -> handshake completes.
      ok_client_context = TLS::Context::Client.new
      ok_client_context.certificate_verifier = RevocationCheckingHandshakeVerifier.new(authority.trust_store, [other_crl])
      TlsHarness.connect(server_context, ok_client_context) do |client_result, server_result|
        raise client_result if client_result.is_a?(Exception)
        raise server_result if server_result.is_a?(Exception)
      end

      # Refused: CRL lists the leaf's serial -> client sends certificate_revoked.
      revoking_crl = build_signed_crl_for_handshake_spec(authority, [leaf_serial])
      revoked_client_context = TLS::Context::Client.new
      revoked_client_context.certificate_verifier = RevocationCheckingHandshakeVerifier.new(authority.trust_store, [revoking_crl])
      TlsHarness.connect(server_context, revoked_client_context) do |client_result, server_result|
        if client_result.is_a?(TLS::CertificateRejected)
          client_result.alert_description.should eq(TLS::AlertDescription::CertificateRevoked)
        else
          fail "expected Beryl::TLS::CertificateRejected, got #{client_result.inspect}"
        end
        if server_result.is_a?(TLS::PeerAlert)
          server_result.alert_description.should eq(TLS::AlertDescription::CertificateRevoked)
        else
          fail "expected Beryl::TLS::PeerAlert, got #{server_result.inspect}"
        end
      end
    end
  end
end

# Builds a signed v2 X.509 CRL under *authority* listing *revoked_serials*.
private def build_signed_crl_for_handshake_spec(
  authority : TestCertificateAuthority::Authority,
  revoked_serials : Array(Bytes),
  *,
  this_update : Time = Time.utc - 1.hour,
  next_update : Time = Time.utc + 1.day,
) : Beryl::Certificates::CertificateRevocationList
  algorithm = DerWriter.sequence(DerWriter.object_identifier("1.2.840.10045.4.3.2"))
  tbs_parts = [
    DerWriter.small_integer(1), # v2
    algorithm,
    TestCertificateAuthority.name(authority.common_name),
    TestCertificateAuthority.time(this_update),
    TestCertificateAuthority.time(next_update),
  ]
  unless revoked_serials.empty?
    entries = revoked_serials.map do |serial|
      DerWriter.sequence(DerWriter.integer(serial), TestCertificateAuthority.time(this_update))
    end
    tbs_parts << DerWriter.element(0x30_u8, DerWriter.concat(entries))
  end
  crl_number_ext = TestCertificateAuthority.extension("2.5.29.20", false, DerWriter.small_integer(1))
  tbs_parts << DerWriter.context(0, DerWriter.sequence(crl_number_ext))
  tbs = DerWriter.element(0x30_u8, DerWriter.concat(tbs_parts))
  signature = authority.private_key.sign(tbs)
  der = DerWriter.sequence(tbs, algorithm, DerWriter.element(0x03_u8, Bytes[0] + signature))
  Beryl::Certificates::CertificateRevocationList.new(der)
end

# A TLS verifier that enforces CRLs through `ChainVerification` and maps
# failures with `CertificateVerifier.alert_for` (RFC 8446 §6.2).
private class RevocationCheckingHandshakeVerifier < TLS::CertificateVerifier
  def initialize(@trust_store : Beryl::Certificates::TrustStore, @revocation_lists : Array(Beryl::Certificates::CertificateRevocationList))
  end

  def verify_chain(chain : Array(Beryl::Certificates::Certificate), hostname : String?) : Nil
    leaf = chain.first? || raise TLS::CertificateRejected.new("the server sent no certificate", TLS::AlertDescription::DecodeError)
    identity = hostname.try { |name| Beryl::Certificates::ServiceIdentity.new(name) }
    Beryl::Certificates::ChainVerification.new(@trust_store).verify(
      leaf, chain[1..],
      identity: identity,
      list_of_revocation_lists: @revocation_lists,
      required_key_usage: Beryl::Certificates::KeyUsage::DigitalSignature,
    )
  rescue failure : Beryl::Certificates::VerificationFailed
    raise TLS::CertificateRejected.new("the certificate chain did not verify: #{failure.message}", TLS::CertificateVerifier.alert_for(failure))
  end
end
