require "../../spec_helper"

private alias TLS = Beryl::TLS
private alias Messages = Beryl::TLS::Messages
private alias ExtensionCodec = Beryl::TLS::Messages::ExtensionCodec
private alias KeyKind = TestCertificateAuthority::KeyKind

private def expect_tls_error(alert : TLS::AlertDescription, message : Regex, &) : Nil
  error = expect_raises(TLS::Error, message) { yield }
  error.alert_description.should eq(alert)
end

private def expect_connected(client, server) : {TLS::Socket::Client, TLS::Socket::Server}
  raise client if client.is_a?(Exception)
  raise server if server.is_a?(Exception)
  {client, server}
end

# A minimal TLS 1.3 server that lets each spec control EncryptedExtensions
# (#134) and send custom post-handshake NewSessionTicket messages (#124).
private class PostHandshakeScriptedServer
  HASH  = TLS::HashAlgorithm::SHA256
  SUITE = TLS::CipherSuite::TLS_AES_128_GCM_SHA256

  property list_of_encrypted_extensions : Array(Messages::Extension) = [] of Messages::Extension
  property list_of_tickets : Array(Messages::NewSessionTicket) = [] of Messages::NewSessionTicket
  property application_reply : String? = nil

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

    schedule.enter_master_stage
    application_digest = @transcript.digest(HASH)
    client_application_secret = schedule.client_application_traffic_secret(application_digest)
    server_application_secret = schedule.server_application_traffic_secret(application_digest)

    finished_message = @record_layer.read_handshake_message
    handshake_type, body = Messages.unwrap(finished_message)
    raise "expected Finished, got #{handshake_type}" unless handshake_type == TLS::HandshakeType::Finished
    finished = Messages::Finished.decode(body, HASH.bytesize)
    unless TLS::KeySchedule.finished_matches?(HASH, client_handshake_secret, @transcript.digest(HASH), finished.verify_data)
      raise "client Finished did not verify"
    end

    @record_layer.write_protection = TLS::RecordProtection.new(SUITE, server_application_secret)
    @record_layer.read_protection = TLS::RecordProtection.new(SUITE, client_application_secret)

    @list_of_tickets.each do |ticket|
      @record_layer.write_handshake(ticket.encode)
    end
    if reply = @application_reply
      @record_layer.write_application_data(reply.to_slice)
    end
    @record_layer.flush unless @list_of_tickets.empty? && @application_reply.nil?

    # Read any alert or close_notify from the client.
    loop do
      break if @record_layer.read_after_handshake.nil?
    end
  end

  private def write_and_record(message : Bytes) : Nil
    @record_layer.write_handshake(message)
    @transcript.add(message)
  end
end

# Runs a Beryl client against a configured `PostHandshakeScriptedServer` and
# yields the connected client socket (or the exception it raised during the
# handshake) along with a proc to read the server's final result.
private def with_post_handshake_server(
  client_context : TLS::Context::Client = TlsHarness.client_context,
  configure : Proc(PostHandshakeScriptedServer, Nil) = ->(_s : PostHandshakeScriptedServer) { },
  & : (TLS::Socket::Client | Exception, Proc(Exception?)) ->
) : Nil
  client_io, server_io = UNIXSocket.pair
  server_result = Channel(Exception?).new(1)
  spawn do
    server = PostHandshakeScriptedServer.new(server_io)
    configure.call(server)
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
  begin
    yield client, -> { server_result.receive }
  ensure
    client.close if client.is_a?(TLS::Socket::Client) && !client.closed?
  end
end

# Reads all post-handshake NewSessionTicket messages sent by a Beryl server
# before application data arrives.
private def read_server_tickets(server_context : TLS::Context::Server, client_certified_key : TLS::CertifiedKey? = nil) : {Array(Messages::NewSessionTicket), ClientCertificatePeer::Ticket?}
  client_io, server_io = UNIXSocket.pair
  server_result = Channel(TLS::Socket::Server | Exception).new(1)
  spawn do
    server = TLS::Socket::Server.new(server_io, server_context, sync_close: true)
    server.print "ok\n"
    server.flush
    server_result.send(server)
  rescue error
    server_io.close
    server_result.send(error)
  end

  peer = ClientCertificatePeer.new(client_io)
  peer.certified_key = client_certified_key
  peer.handshake

  tickets = [] of Messages::NewSessionTicket
  first_resumable : ClientCertificatePeer::Ticket? = nil
  record_layer = peer.@record_layer
  loop do
    record = record_layer.read_after_handshake || break
    content_type, content = record
    if content_type.handshake?
      handshake_type, body = Messages.unwrap(content)
      if handshake_type == TLS::HandshakeType::NewSessionTicket
        ticket = Messages::NewSessionTicket.decode(body)
        tickets << ticket
        if first_resumable.nil?
          psk = TLS::KeySchedule.resumption_pre_shared_key(ClientCertificatePeer::CIPHER_SUITE.hash_algorithm, peer.@resumption_master_secret, ticket.ticket_nonce)
          first_resumable = ClientCertificatePeer::Ticket.new(ticket.ticket, psk, ticket.ticket_age_add)
        end
      end
    elsif content_type.application_data?
      break
    end
  end

  server = begin
    server_result.receive
  ensure
    client_io.close
  end
  begin
    raise server if server.is_a?(Exception)
  ensure
    server.close if server.is_a?(TLS::Socket::Server) && !server.closed?
  end
  {tickets, first_resumable}
end

# Issues a valid client certificate from *authority* whose DER encoding is
# exactly *target_bytesize* bytes, using a non-critical private extension.
private def issue_client_cert_of_exact_bytesize(authority : TestCertificateAuthority::Authority, target_bytesize : Int32) : TLS::CertifiedKey
  client_key, public_key_info = TestCertificateAuthority.generate_key(KeyKind::P256)
  subject_key_id = TestCertificateAuthority.key_identifier(public_key_info)
  issuer_key_id = TestCertificateAuthority.key_identifier(
    TestCertificateAuthority.p256_public_key_info(authority.private_key.public_key)
  )
  base_extensions = [
    TestCertificateAuthority.extension("2.5.29.19", true, DerWriter.element(0x30_u8, Bytes.empty)),
    TestCertificateAuthority.extension("2.5.29.15", true, DerWriter.element(0x03_u8, Bytes[7, 0x80])),
    TestCertificateAuthority.extension("2.5.29.37", false,
      DerWriter.element(0x30_u8, DerWriter.object_identifier(TestCertificateAuthority::CLIENT_AUTHENTICATION))),
    TestCertificateAuthority.extension("2.5.29.35", false, DerWriter.sequence(DerWriter.element(0x80_u8, issuer_key_id))),
    TestCertificateAuthority.extension("2.5.29.14", false, DerWriter.octet_string(subject_key_id)),
  ]
  not_before = Time.utc - 1.day
  not_after = Time.utc + 30.days

  # Probe base size, then adjust padding until DER size matches target_bytesize
  # exactly (ECDSA DER signatures vary between 70 and 72 bytes).
  padding_bytesize = target_bytesize - 600
  loop do
    extensions = base_extensions + [
      TestCertificateAuthority.extension("1.3.6.1.4.1.99999.1", false, DerWriter.octet_string(Bytes.new(padding_bytesize, 0x41_u8))),
    ]
    cert = TestCertificateAuthority.build(
      issuer_name: authority.common_name, subject_name: "client.example",
      subject_public_key_info: public_key_info, extensions: extensions,
      not_before: not_before, not_after: not_after, signer: authority.private_key,
    )
    delta = target_bytesize - cert.encoded.size
    return TLS::CertifiedKey.new([cert], client_key) if delta == 0
    padding_bytesize += delta
  end
end

describe "Beryl::TLS RFC 8446 post-handshake, ticket, session cache, key schedule, and timeout limits" do
  describe "KeyUpdate per-minute limit (RFC 8446 §4.6.3, #123)" do
    it "accepts 1 and 32 KeyUpdates in a minute and refuses the 33rd (unexpected_message)" do
      [1, 32].each do |update_count|
        client_context = TlsHarness.client_context
        client_context.limits = TLS::Limits.new(largest_record_count_per_key: 1_u64)
        TlsHarness.connect(TlsHarness.server_context, client_context) do |client_result, server_result|
          client, server = expect_connected(client_result, server_result)
          # With largest_record_count_per_key = 1, the first write uses key 0 and
          # each subsequent write triggers one KeyUpdate before sending data.
          (update_count + 1).times do |index|
            client.print "m#{index}\n"
            client.flush
            server.gets.should eq("m#{index}")
          end
          client.sent_key_update_count.should eq(update_count)
        end
      end

      client_context = TlsHarness.client_context
      client_context.limits = TLS::Limits.new(largest_record_count_per_key: 1_u64)
      TlsHarness.connect(TlsHarness.server_context, client_context) do |client_result, server_result|
        client, server = expect_connected(client_result, server_result)
        33.times do |index|
          client.print "m#{index}\n"
          client.flush
          server.gets.should eq("m#{index}")
        end
        client.sent_key_update_count.should eq(32)
        client.print "m33\n"
        client.flush
        client.sent_key_update_count.should eq(33)
        expect_tls_error(TLS::AlertDescription::UnexpectedMessage, /\Amore than 32 KeyUpdates in a minute\z/) do
          server.gets
        end
      end
    end
  end

  describe "NewSessionTicket lifetime limits (RFC 8446 §4.6.1, #124)" do
    it "stores 1 s and 604,800 s tickets, ignores 0 s, refuses 604,801 s (illegal_parameter), and caps server lifetime at 604,800 s" do
      # Valid stored lifetimes: 1 s and 604,800 s; 0 s ignored without error.
      [
        {1_u32, 1},
        {604_800_u32, 1},
        {0_u32, 0},
      ].each do |lifetime, expected_cache_size|
        client_context = TlsHarness.client_context
        configure = ->(server : PostHandshakeScriptedServer) : Nil do
          server.list_of_tickets = [Messages::NewSessionTicket.new(lifetime, 0_u32, Bytes[0], Bytes[1, 2, 3])]
          server.application_reply = "ok\n"
        end
        with_post_handshake_server(client_context, configure) do |client, receive_server_error|
          raise client if client.is_a?(Exception)
          client.gets.should eq("ok")
          client_context.session_cache.size.should eq(expected_cache_size)
          client.close
          server_error = receive_server_error.call
          raise server_error if server_error
        end
      end

      # One step above: 604,801 s -> illegal_parameter.
      over_context = TlsHarness.client_context
      over_configure = ->(server : PostHandshakeScriptedServer) : Nil do
        server.list_of_tickets = [Messages::NewSessionTicket.new(604_801_u32, 0_u32, Bytes[0], Bytes[1, 2, 3])]
        server.application_reply = "ok\n"
      end
      with_post_handshake_server(over_context, over_configure) do |client, receive_server_error|
        raise client if client.is_a?(Exception)
        expect_tls_error(TLS::AlertDescription::IllegalParameter, /\Aa ticket lifetime of 604801 seconds\z/) do
          client.gets
        end
        over_context.session_cache.size.should eq(0)
        client.close
        server_error = receive_server_error.call
        if server_error.is_a?(TLS::PeerAlert)
          server_error.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
        else
          fail "expected Beryl::TLS::PeerAlert, got #{server_error.inspect}"
        end
      end

      # Server cap: Context::Server#ticket_lifetime = 8 days sends 604,800 s on the wire.
      server_context = TlsHarness.server_context
      server_context.ticket_lifetime = 8.days
      tickets, _ = read_server_tickets(server_context)
      tickets.should_not be_empty
      tickets.each { |ticket| ticket.ticket_lifetime.should eq(604_800_u32) }
    end
  end

  describe "NewSessionTicket.decode field length limits (RFC 8446 / RFC 9846 §4.6.1, #125)" do
    it "decodes 0/255-byte nonces, 1/65,535-byte tickets, and 0/65,534/65,535-byte extensions, and refuses a 0-byte ticket or truncated extensions (decode_error)" do
      smallest = Messages::NewSessionTicket.new(60_u32, 1_u32, Bytes.empty, Bytes[0x01])
      decoded_small = Messages::NewSessionTicket.decode(Messages.unwrap(smallest.encode)[1])
      decoded_small.ticket_nonce.should be_empty
      decoded_small.ticket.should eq(Bytes[0x01])
      decoded_small.list_of_extensions.should be_empty

      # 65,534-byte extensions block (RFC 8446 §4.6.1 maximum: 4-byte header + 65,530-byte body).
      ext_65534 = Messages::Extension.new(0x7777_u16, Bytes.new(65_530, 0xCC_u8))
      ticket_65534 = Messages::NewSessionTicket.new(
        604_800_u32, 2_u32, Bytes.new(255, 0xAA_u8), Bytes.new(65_535, 0xBB_u8), [ext_65534]
      )
      decoded_65534 = Messages::NewSessionTicket.decode(Messages.unwrap(ticket_65534.encode)[1])
      decoded_65534.ticket_nonce.size.should eq(255)
      decoded_65534.ticket.size.should eq(65_535)
      decoded_65534.list_of_extensions.size.should eq(1)
      decoded_65534.list_of_extensions.first.contents.size.should eq(65_530)

      # 65,535-byte extensions block (1 byte past RFC 8446's 65,534; permitted by RFC 9846 §4.6.1
      # and decoded across the full 2-byte length range by Beryl: 4-byte header + 65,531-byte body).
      ext_65535 = Messages::Extension.new(0x7777_u16, Bytes.new(65_531, 0xDD_u8))
      ticket_65535 = Messages::NewSessionTicket.new(604_800_u32, 3_u32, Bytes.empty, Bytes[0x01], [ext_65535])
      decoded_65535 = Messages::NewSessionTicket.decode(Messages.unwrap(ticket_65535.encode)[1])
      decoded_65535.list_of_extensions.size.should eq(1)
      decoded_65535.list_of_extensions.first.contents.size.should eq(65_531)

      empty_ticket = Messages::NewSessionTicket.new(60_u32, 1_u32, Bytes.empty, Bytes.empty)
      expect_tls_error(TLS::AlertDescription::DecodeError, /\Aa vector of 0 bytes, below its minimum of 1\z/) do
        Messages::NewSessionTicket.decode(Messages.unwrap(empty_ticket.encode)[1])
      end

      truncated_extensions = Messages.unwrap(ticket_65535.encode)[1][0...-1]
      expect_tls_error(TLS::AlertDescription::DecodeError, /\Aa structure needs 65535 bytes, 65534 are left\z/) do
        Messages::NewSessionTicket.decode(truncated_extensions)
      end
    end
  end

  describe "Server session_ticket_count limits (RFC 8446 §4.6.1, #126)" do
    it "accepts 0 and 16 (sending 0 and 16 NewSessionTickets) and refuses -1 and 17 (ArgumentError)" do
      context = TLS::Context::Server.new
      expect_raises(ArgumentError, /\Aa session ticket count of -1; 0 to 16 are allowed\z/) do
        context.session_ticket_count = -1
      end
      expect_raises(ArgumentError, /\Aa session ticket count of 17; 0 to 16 are allowed\z/) do
        context.session_ticket_count = 17
      end

      zero_context = TlsHarness.server_context
      zero_context.session_ticket_count = 0
      zero_context.session_tickets_enabled?.should be_false
      zero_tickets, _ = read_server_tickets(zero_context)
      zero_tickets.size.should eq(0)

      max_context = TlsHarness.server_context
      max_context.session_ticket_count = 16
      max_context.session_tickets_enabled?.should be_true
      max_tickets, _ = read_server_tickets(max_context)
      max_tickets.size.should eq(16)
    end
  end

  describe "Server ticket_key length limits (RFC 8446 §4.6.1, #127)" do
    it "accepts a 32-byte key (allowing cross-context resumption) and refuses 31 and 33 bytes (ArgumentError)" do
      context = TLS::Context::Server.new
      expect_raises(ArgumentError, /\Aa ticket key is 32 bytes, not 31\z/) do
        context.ticket_key = Bytes.new(31, 1_u8)
      end
      expect_raises(ArgumentError, /\Aa ticket key is 32 bytes, not 33\z/) do
        context.ticket_key = Bytes.new(33, 1_u8)
      end

      shared_key = Bytes.new(32) { |i| (i + 1).to_u8 }
      first_server = TlsHarness.server_context
      first_server.ticket_key = shared_key
      second_server = TlsHarness.server_context
      second_server.ticket_key = shared_key
      client_context = TlsHarness.client_context

      TlsHarness.connect(first_server, client_context) do |client_result, server_result|
        client, server = expect_connected(client_result, server_result)
        client.print "a\n"
        client.flush
        server.gets.should eq("a")
        server.print "b\n"
        server.flush
        client.gets.should eq("b")
      end

      TlsHarness.connect(second_server, client_context) do |client_result, server_result|
        client, server = expect_connected(client_result, server_result)
        client.resumed?.should be_true
        server.resumed?.should be_true
      end
    end
  end

  describe "Server client certificate bytesize cap for tickets (RFC 8446 §4.6.1, #128)" do
    it "sends tickets for 0 bytes and exact 32,768 bytes (and resumes), and sends no ticket for 32,769 bytes" do
      client_authority = TestCertificateAuthority::Authority.new("Client Ticket Cap CA")
      build_server_context = -> : TLS::Context::Server do
        ctx = TlsHarness.server_context
        ctx.client_verify_mode = TLS::ClientVerifyMode::Optional
        ctx.client_trust_store = client_authority.trust_store
        ctx.session_ticket_count = 1
        ctx
      end

      # Smallest valid: no client certificate (0 bytes) -> ticket sent.
      no_cert_tickets, _ = read_server_tickets(build_server_context.call, nil)
      no_cert_tickets.size.should eq(1)

      # Largest valid: exact 32,768 bytes -> ticket sent and resumes.
      exact_max_key = issue_client_cert_of_exact_bytesize(client_authority, 32_768)
      exact_max_key.list_of_certificates.sum(&.encoded.size).should eq(32_768)
      server_context = build_server_context.call
      max_tickets, resumable = read_server_tickets(server_context, exact_max_key)
      max_tickets.size.should eq(1)
      resumable.should_not be_nil

      # Resume with that ticket to prove the 32,768-byte chain survives round-trip sealing.
      client_io, server_io = UNIXSocket.pair
      client_io.read_timeout = 2.seconds
      client_io.write_timeout = 2.seconds
      server_result = Channel(TLS::Socket::Server | Exception).new(1)
      spawn do
        server_result.send(TLS::Socket::Server.new(server_io, server_context, sync_close: true))
      rescue error
        server_io.close
        server_result.send(error)
      end
      server : TLS::Socket::Server | Exception | Nil = nil
      begin
        resume_peer = ClientCertificatePeer.new(client_io)
        resume_peer.handshake(resumable)
        # Drain the server's ~33 KiB post-handshake ticket (bounded by client_io.read_timeout).
        resume_peer.read_ticket.should_not be_nil
        server = server_result.receive
        raise server if server.is_a?(Exception)
        resume_peer.resumed?.should be_true
        server.resumed?.should be_true
        server.peer_certificate.should eq(exact_max_key.list_of_certificates.first)
      ensure
        client_io.close unless client_io.closed?
        server ||= server_result.receive
        server.close if server.is_a?(TLS::Socket::Server) && !server.closed?
      end

      # One step above: exact 32,769 bytes -> no NewSessionTicket sent.
      over_max_key = issue_client_cert_of_exact_bytesize(client_authority, 32_769)
      over_max_key.list_of_certificates.sum(&.encoded.size).should eq(32_769)
      over_tickets, _ = read_server_tickets(build_server_context.call, over_max_key)
      over_tickets.size.should eq(0)
    end
  end

  describe "SessionCache bounds and single-use behavior (RFC 8446 §C.4, #129)" do
    it "keeps at most 4 tickets per name and 256 names, evicting the oldest, and hands out each ticket once" do
      cache = TLS::SessionCache.new
      cache.largest_server_name_count.should eq(256)
      cache.largest_ticket_count_per_name.should eq(4)
      verifier = TLS::InsecureVerifier.new
      now = Time.instant
      make_ticket = ->(host : String, id : UInt8) : TLS::SessionTicket do
        TLS::SessionTicket.new(host, TLS::CipherSuite::TLS_AES_128_GCM_SHA256, Bytes.new(32, id),
          Bytes[id], 0_u32, now, 1.hour, nil, verifier)
      end

      # 4 tickets for one name kept; 5th drops oldest (id 1).
      (1_u8..4_u8).each { |id| cache.store(make_ticket.call("a.example", id)) }
      cache.size.should eq(4)
      cache.store(make_ticket.call("a.example", 5_u8))
      cache.size.should eq(4)

      taken_ids = Array(UInt8?).new(4) { cache.take("a.example", now).try(&.ticket[0]) }
      taken_ids.should eq([5_u8, 4_u8, 3_u8, 2_u8])
      cache.take("a.example", now).should be_nil

      # 256 distinct names kept; 257th drops the oldest name ("host-0.example").
      256.times { |i| cache.store(make_ticket.call("host-#{i}.example", (i & 0xFF).to_u8)) }
      cache.size.should eq(256)
      cache.store(make_ticket.call("host-256.example", 1_u8))
      cache.size.should eq(256)
      cache.take("host-0.example", now).should be_nil
      cache.take("host-1.example", now).should_not be_nil
      cache.take("host-1.example", now).should be_nil
      cache.take("host-256.example", now).should_not be_nil
    end
  end

  describe Beryl::TLS::KeySchedule do
    describe ".expand_label" do
      it "derives key material for a typical TLS 1.3 label and context (RFC 8446 §7.1, #130)" do
        secret = Bytes.new(32, 0x11_u8)
        derived = TLS::KeySchedule.expand_label(TLS::HashAlgorithm::SHA256, secret, "derived", Bytes.new(32, 0x33_u8), 32)
        derived.size.should eq(32)
      end

      context "at the boundary: 0-byte (exporter interop), 1-byte, and 249-byte labels and 0-byte and 255-byte contexts" do
        it "accepts 0-byte, 1-byte, and 249-byte labels and 0/255-byte contexts (RFC 8446 §7.1, §7.5, #130)" do
          secret = Bytes.new(32, 0x11_u8)
          # 0-byte caller label yields 6-byte "tls13 ": Beryl's deliberate
          # interoperability exception for BoringSSL BoGo's
          # ExportKeyingMaterial-{No,Empty}Context-TLS-TLS13 cases (RFC 8446
          # §7.1 specifies a 7-byte minimum for the prefixed label, while §7.5
          # defines exporter construction).
          TLS::KeySchedule.expand_label(TLS::HashAlgorithm::SHA256, secret, "", Bytes.empty, 32).size.should eq(32)
          TLS::KeySchedule.export_keying_material(TLS::HashAlgorithm::SHA256, secret, "", Bytes.empty, 32).size.should eq(32)
          TLS::KeySchedule.expand_label(TLS::HashAlgorithm::SHA256, secret, "a", Bytes.empty, 32).size.should eq(32)
          TLS::KeySchedule.expand_label(TLS::HashAlgorithm::SHA256, secret, "a" * 249, Bytes.new(255, 0x22_u8), 32).size.should eq(32)
        end
      end

      context "just past the boundary: 250-byte label, 256-byte context, and output lengths outside 0..65535" do
        it "refuses 250-byte label, 256-byte context, and out-of-range output lengths with ArgumentError (RFC 8446 §7.1, #130)" do
          secret = Bytes.new(32, 0x11_u8)

          expect_raises(ArgumentError, /\Aa label of 250 bytes\z/) do
            TLS::KeySchedule.expand_label(TLS::HashAlgorithm::SHA256, secret, "a" * 250, Bytes.empty, 32)
          end
          expect_raises(ArgumentError, /\Aa context of 256 bytes\z/) do
            TLS::KeySchedule.expand_label(TLS::HashAlgorithm::SHA256, secret, "a", Bytes.new(256, 0x22_u8), 32)
          end
          expect_raises(ArgumentError, /\Aan output length of -1 bytes\z/) do
            TLS::KeySchedule.expand_label(TLS::HashAlgorithm::SHA256, secret, "a", Bytes.empty, -1)
          end
          expect_raises(Beryl::Crypto::DerivedKeyTooLong, /\AHKDF on this hash gives at most 8160 bytes, not 65535\z/) do
            TLS::KeySchedule.expand_label(TLS::HashAlgorithm::SHA256, secret, "a", Bytes.empty, 65_535)
          end
          expect_raises(Beryl::Crypto::DerivedKeyTooLong, /\AHKDF on this hash gives at most 12240 bytes, not 65535\z/) do
            TLS::KeySchedule.expand_label(TLS::HashAlgorithm::SHA384, Bytes.new(48, 0x11_u8), "a", Bytes.empty, 65_535)
          end
          expect_raises(ArgumentError, /\Aan output length of 65536 bytes\z/) do
            TLS::KeySchedule.expand_label(TLS::HashAlgorithm::SHA256, secret, "a", Bytes.empty, 65_536)
          end
        end
      end
    end
  end

  describe "export_keying_material length limits (RFC 8446 §7.5, #131)" do
    it "exports 0, 1, 8,160 (SHA-256), and 12,240 (SHA-384) bytes, and refuses -1, max + 1, and 65,536 without OverflowError" do
      [
        {TLS::CipherSuite::TLS_AES_128_GCM_SHA256, 8_160},
        {TLS::CipherSuite::TLS_AES_256_GCM_SHA384, 12_240},
      ].each do |suite, largest_bytesize|
        server_context = TlsHarness.server_context
        server_context.list_of_cipher_suites = [suite]
        client_context = TlsHarness.client_context
        client_context.list_of_cipher_suites = [suite]

        TlsHarness.connect(server_context, client_context) do |client_result, server_result|
          client, server = expect_connected(client_result, server_result)

          client.export_keying_material("EXPORTER-edge", Bytes.empty, 0).should eq(Bytes.empty)
          server.export_keying_material("EXPORTER-edge", Bytes.empty, 0).should eq(Bytes.empty)

          client.export_keying_material("EXPORTER-edge", Bytes.empty, 1)
            .should eq(server.export_keying_material("EXPORTER-edge", Bytes.empty, 1))

          max_client = client.export_keying_material("EXPORTER-edge", "ctx".to_slice, largest_bytesize)
          max_server = server.export_keying_material("EXPORTER-edge", "ctx".to_slice, largest_bytesize)
          max_client.size.should eq(largest_bytesize)
          max_client.should eq(max_server)

          expect_raises(ArgumentError, /\Aan output length of -1 bytes\z/) do
            client.export_keying_material("EXPORTER-edge", Bytes.empty, -1)
          end
          expect_raises(Beryl::Crypto::DerivedKeyTooLong, /\AHKDF on this hash gives at most #{largest_bytesize} bytes, not #{largest_bytesize + 1}\z/) do
            client.export_keying_material("EXPORTER-edge", Bytes.empty, largest_bytesize + 1)
          end
          expect_raises(Beryl::Crypto::DerivedKeyTooLong, /\AHKDF on this hash gives at most #{largest_bytesize} bytes, not 65535\z/) do
            client.export_keying_material("EXPORTER-edge", Bytes.empty, 65_535)
          end
          expect_raises(ArgumentError, /\Aan output length of 65536 bytes\z/) do
            client.export_keying_material("EXPORTER-edge", Bytes.empty, 65_536)
          end
        end
      end
    end
  end

  describe "RecordLayer refused early-data skip budget edges (RFC 8446 §4.2.10, #132)" do
    it "refuses the first record with budget 0, skips records totaling exact budget (16,384), and refuses 1 byte over (bad_record_mac)" do
      suite = TLS::CipherSuite::TLS_AES_128_GCM_SHA256
      early = TLS::RecordProtection.new(suite, Bytes.new(32, 1))
      handshake = TLS::RecordProtection.new(suite, Bytes.new(32, 2))
      valid_handshake_record = handshake.seal(TLS::ContentType::Handshake, Bytes[20, 0, 0, 0])

      # Smallest valid budget (0): no skipping; first failed record is bad_record_mac.
      zero_layer = TLS::RecordLayer.new(IO::Memory.new(early.seal(TLS::ContentType::ApplicationData, Bytes[1]) + valid_handshake_record))
      zero_layer.read_protection = TLS::RecordProtection.new(suite, Bytes.new(32, 2))
      zero_layer.early_data_skip_budget = 0
      expect_tls_error(TLS::AlertDescription::BadRecordMac, /\Aa record failed authentication\z/) do
        zero_layer.read_handshake_message
      end

      # Largest valid: 16 records of 1,024-byte ciphertext (1,007 plaintext + 1 type + 16 tag) = exact 16,384 bytes.
      exact_early = IO::Memory.new
      16.times do
        record = early.seal(TLS::ContentType::ApplicationData, Bytes.new(1_007, 0xAA_u8))
        (record.size - 5).should eq(1_024)
        exact_early.write(record)
      end
      exact_early.write(valid_handshake_record)
      exact_layer = TLS::RecordLayer.new(IO::Memory.new(exact_early.to_slice))
      exact_layer.read_protection = TLS::RecordProtection.new(suite, Bytes.new(32, 2))
      exact_layer.early_data_skip_budget = 16_384
      exact_layer.read_handshake_message.should eq(Bytes[20, 0, 0, 0])
      exact_layer.early_data_skip_budget.should eq(0)

      # One byte over (16,385 bytes total ciphertext): 15 records of 1,024 + 1 record of 1,025 -> bad_record_mac.
      over_early = IO::Memory.new
      15.times { over_early.write(early.seal(TLS::ContentType::ApplicationData, Bytes.new(1_007, 0xAA_u8))) }
      over_record = early.seal(TLS::ContentType::ApplicationData, Bytes.new(1_008, 0xAA_u8))
      (over_record.size - 5).should eq(1_025)
      over_early.write(over_record)
      over_early.write(valid_handshake_record)
      over_layer = TLS::RecordLayer.new(IO::Memory.new(over_early.to_slice))
      over_layer.read_protection = TLS::RecordProtection.new(suite, Bytes.new(32, 2))
      over_layer.early_data_skip_budget = 16_384
      expect_tls_error(TLS::AlertDescription::BadRecordMac, /\Aa record failed authentication\z/) do
        over_layer.read_handshake_message
      end
    end
  end

  describe Beryl::TLS::Limits do
    describe ".new" do
      it "completes a handshake inside a short 2 s deadline and raises HandshakeTimeout when expired (#133)" do
        server_context = TlsHarness.server_context
        server_context.limits = TLS::Limits.new(handshake_timeout: 2.seconds)
        client_context = TlsHarness.client_context
        client_context.limits = TLS::Limits.new(handshake_timeout: 2.seconds)

        TlsHarness.connect(server_context, client_context) do |client_result, server_result|
          client, server = expect_connected(client_result, server_result)
          client.print "fast\n"
          client.flush
          server.gets.should eq("fast")
        end

        client_io, server_io = UNIXSocket.pair
        timeout_context = TlsHarness.server_context
        timeout_context.limits = TLS::Limits.new(handshake_timeout: 100.milliseconds)
        begin
          expect_raises(TLS::HandshakeTimeout, /\Athe handshake took longer than 00:00:00\.100000000\z/) do
            TLS::Socket::Server.new(server_io, timeout_context, sync_close: true)
          end
        ensure
          client_io.close
        end
      end

      context "at the boundary: smallest positive handshake_timeout (1 nanosecond)" do
        it "accepts 1 nanosecond as the smallest positive handshake_timeout (#133)" do
          TLS::Limits.new(handshake_timeout: 1.nanosecond).handshake_timeout.should eq(1.nanosecond)
        end
      end

      context "just past the boundary: zero and negative handshake_timeout" do
        it "refuses zero and negative handshake_timeout durations with ArgumentError (#133)" do
          expect_raises(ArgumentError, /\Aa handshake timeout must be positive\z/) do
            TLS::Limits.new(handshake_timeout: Time::Span.zero)
          end
          expect_raises(ArgumentError, /\Aa handshake timeout must be positive\z/) do
            TLS::Limits.new(handshake_timeout: -1.nanosecond)
          end
          expect_raises(ArgumentError, /\Aa handshake timeout must be positive\z/) do
            TLS::Limits.new(handshake_timeout: -1.second)
          end
        end
      end
    end
  end

  describe "Client EncryptedExtensions allowed and offered checks (RFC 8446 §4.2, §4.3.1, #134)" do
    it "accepts offered server_name, ALPN, record_size_limit, and supported_groups, refuses unoffered extensions (unsupported_extension), and refuses disallowed offered extensions (illegal_parameter)" do
      # Valid: all four allowed extensions offered and echoed in EncryptedExtensions.
      valid_context = TlsHarness.client_context
      valid_context.alpn_protocols = ["h2"]
      valid_configure = ->(server : PostHandshakeScriptedServer) : Nil do
        server.list_of_encrypted_extensions = [
          Messages::Extension.new(TLS::ExtensionType::ServerName.value, Bytes.empty),
          Messages::Extension.new(TLS::ExtensionType::ApplicationLayerProtocolNegotiation.value, ExtensionCodec.encode_protocol_names(["h2"])),
          Messages::Extension.new(TLS::ExtensionType::RecordSizeLimit.value, ExtensionCodec.encode_record_size_limit(16_385)),
          Messages::Extension.new(TLS::ExtensionType::SupportedGroups.value, ExtensionCodec.encode_u16_list([TLS::NamedGroup::X25519.value])),
        ]
      end
      with_post_handshake_server(valid_context, valid_configure) do |client, receive_server_error|
        raise client if client.is_a?(Exception)
        client.alpn_protocol.should eq("h2")
        client.close
        server_error = receive_server_error.call
        raise server_error if server_error
      end

      # Refused (not offered): early_data (42) -> unsupported_extension.
      unoffered_configure = ->(server : PostHandshakeScriptedServer) : Nil do
        server.list_of_encrypted_extensions = [Messages::Extension.new(TLS::ExtensionType::EarlyData.value, Bytes.empty)]
      end
      with_post_handshake_server(TlsHarness.client_context, unoffered_configure) do |client, receive_server_error|
        if client.is_a?(TLS::Error)
          client.message.should eq("the server sent extension 42, which the client did not offer")
          client.alert_description.should eq(TLS::AlertDescription::UnsupportedExtension)
        else
          fail "expected Beryl::TLS::Error, got #{client.inspect}"
        end
        server_error = receive_server_error.call
        if server_error.is_a?(TLS::PeerAlert)
          server_error.alert_description.should eq(TLS::AlertDescription::UnsupportedExtension)
        else
          fail "expected Beryl::TLS::PeerAlert, got #{server_error.inspect}"
        end
      end

      # Refused (offered, disallowed in EncryptedExtensions): key_share, supported_versions,
      # psk_key_exchange_modes, signature_algorithms, signature_algorithms_cert, and pre_shared_key.
      disallowed_types = [
        TLS::ExtensionType::KeyShare,
        TLS::ExtensionType::SupportedVersions,
        TLS::ExtensionType::PskKeyExchangeModes,
        TLS::ExtensionType::SignatureAlgorithms,
        TLS::ExtensionType::SignatureAlgorithmsCert,
        TLS::ExtensionType::PreSharedKey,
      ]
      disallowed_types.each do |extension_type|
        ctx = TlsHarness.client_context
        if extension_type.pre_shared_key?
          ctx.session_cache.store(TLS::SessionTicket.new(
            "localhost", TLS::CipherSuite::TLS_AES_128_GCM_SHA256, Bytes.new(32, 0x55_u8),
            Bytes[1, 2, 3], 0_u32, Time.instant, 1.hour, nil, ctx.certificate_verifier,
          ))
        end
        configure = ->(server : PostHandshakeScriptedServer) : Nil do
          server.list_of_encrypted_extensions = [Messages::Extension.new(extension_type.value, Bytes[0, 0])]
        end
        with_post_handshake_server(ctx, configure) do |client, receive_server_error|
          if client.is_a?(TLS::Error)
            client.message.should eq("#{extension_type} in EncryptedExtensions")
            client.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
          else
            fail "expected Beryl::TLS::Error, got #{client.inspect}"
          end
          server_error = receive_server_error.call
          if server_error.is_a?(TLS::PeerAlert)
            server_error.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
          else
            fail "expected Beryl::TLS::PeerAlert, got #{server_error.inspect}"
          end
        end
      end
    end
  end
end
