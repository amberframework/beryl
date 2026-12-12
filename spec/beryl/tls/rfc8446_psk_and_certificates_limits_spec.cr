require "../../spec_helper"

private alias TLS = Beryl::TLS
private alias Messages = Beryl::TLS::Messages
private alias ExtensionCodec = Beryl::TLS::Messages::ExtensionCodec
private alias KeyKind = TestCertificateAuthority::KeyKind

private def expect_tls_error(alert : TLS::AlertDescription, message : Regex, &) : Nil
  error = expect_raises(TLS::Error, message) { yield }
  error.alert_description.should eq(alert)
end

# A minimal TLS 1.3 client that offers a sealed session ticket and lets each
# spec control `psk_key_exchange_modes`, `pre_shared_key` placement, binder
# length or corruption, and second ClientHello cookie behavior.
private class PskScriptedClient
  SUITE = TLS::CipherSuite::TLS_AES_128_GCM_SHA256
  HASH  = TLS::HashAlgorithm::SHA256

  property psk_modes : Bytes = Bytes[TLS::PskKeyExchangeMode::PskDheKe.value]
  property is_placing_psk_before_last : Bool = false
  property binder_bytesize : Int32 = 32
  property? is_corrupting_binder : Bool = false
  property? is_adding_unsolicited_cookie_after_hrr : Bool = false
  property list_of_supported_groups : Array(UInt16) = [TLS::NamedGroup::X25519.value]
  getter? resumed : Bool = false

  @transcript = TLS::TranscriptHash.new

  def initialize(io : IO)
    @record_layer = TLS::RecordLayer.new(io)
    @randomness = TLS::HandshakeRandomness.new
  end

  def perform(ticket : Bytes? = nil, pre_shared_key : Bytes? = nil, age_add : UInt32 = 0_u32) : Nil
    key_exchange = TLS::KeyExchange.generate(TLS::NamedGroup::X25519, @randomness)
    list_of_extensions = [
      Messages::Extension.new(TLS::ExtensionType::ServerName.value, ExtensionCodec.encode_server_name("localhost")),
      Messages::Extension.new(TLS::ExtensionType::SupportedGroups.value, ExtensionCodec.encode_u16_list(@list_of_supported_groups)),
      Messages::Extension.new(TLS::ExtensionType::SignatureAlgorithms.value,
        ExtensionCodec.encode_u16_list(TLS::CertificateVerifier::LIST_OF_VERIFIED_SIGNATURE_SCHEMES.map(&.value))),
      Messages::Extension.new(TLS::ExtensionType::KeyShare.value, ExtensionCodec.encode_client_key_shares(
        [ExtensionCodec::KeyShareEntry.new(TLS::NamedGroup::X25519.value, key_exchange.public_key_bytes)])),
      Messages::Extension.new(TLS::ExtensionType::SupportedVersions.value,
        ExtensionCodec.encode_client_supported_versions([TLS::ProtocolVersion::TLS_1_3])),
      Messages::Extension.new(TLS::ExtensionType::PskKeyExchangeModes.value, ExtensionCodec.encode_psk_modes(@psk_modes)),
    ]

    client_hello = Messages::ClientHello.new(@randomness.random_bytes(32), Bytes.empty, [SUITE.value], list_of_extensions)
    first_message = if ticket && pre_shared_key
                      encode_with_psk(client_hello, ticket, pre_shared_key, age_add)
                    else
                      client_hello.encode
                    end

    @record_layer.write_handshake(first_message, legacy_record_version: TLS::ProtocolVersion::TLS_1_0)
    @record_layer.flush
    @transcript.add(first_message)

    server_hello_message = @record_layer.read_handshake_message
    server_hello = Messages::ServerHello.decode(Messages.unwrap(server_hello_message)[1])
    if server_hello.hello_retry_request?
      @transcript.replace_with_message_hash(HASH)
      @transcript.add(server_hello_message)

      selected_group_bytes = server_hello.extension(TLS::ExtensionType::KeyShare) || raise "HRR without key_share"
      selected_group = TLS::NamedGroup.from_value(ExtensionCodec.decode_selected_group(selected_group_bytes))
      key_exchange = TLS::KeyExchange.generate(selected_group, @randomness)

      second_extensions = client_hello.list_of_extensions.map do |ext|
        if ext.type? == TLS::ExtensionType::KeyShare
          Messages::Extension.new(TLS::ExtensionType::KeyShare.value, ExtensionCodec.encode_client_key_shares(
            [ExtensionCodec::KeyShareEntry.new(selected_group.value, key_exchange.public_key_bytes)]))
        else
          ext
        end
      end
      if @is_adding_unsolicited_cookie_after_hrr
        second_extensions << Messages::Extension.new(TLS::ExtensionType::Cookie.value, ExtensionCodec.encode_cookie(Bytes[1]))
      end
      second_hello = Messages::ClientHello.new(client_hello.random, client_hello.legacy_session_id,
        client_hello.list_of_cipher_suites, second_extensions)
      second_message = second_hello.encode
      @record_layer.write_handshake(second_message)
      @record_layer.flush
      @transcript.add(second_message)

      server_hello_message = @record_layer.read_handshake_message
      server_hello = Messages::ServerHello.decode(Messages.unwrap(server_hello_message)[1])
    end

    @resumed = server_hello.has_extension?(TLS::ExtensionType::PreSharedKey)
    server_share = ExtensionCodec.decode_server_key_share(server_hello.extension(TLS::ExtensionType::KeyShare) || raise "no key_share")
    @transcript.add(server_hello_message)

    schedule = TLS::KeySchedule.new(HASH, @resumed ? pre_shared_key : nil)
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

  private def encode_with_psk(client_hello : Messages::ClientHello, ticket : Bytes, pre_shared_key : Bytes, age_add : UInt32) : Bytes
    identity = ExtensionCodec::PskIdentity.new(ticket, age_add)
    placeholder = Bytes.new(@binder_bytesize, 0x00_u8)
    client_hello.list_of_extensions << Messages::Extension.new(
      TLS::ExtensionType::PreSharedKey.value,
      ExtensionCodec.encode_client_pre_shared_key([identity], [placeholder]),
    )
    if @is_placing_psk_before_last
      client_hello.list_of_extensions << Messages::Extension.new(TLS::ExtensionType::Padding.value, Bytes.empty)
      return client_hello.encode
    end
    message = client_hello.encode
    prefix = message[0, Messages::ClientHello.binder_prefix_bytesize(message, [placeholder])]
    binder_key = TLS::KeySchedule.new(HASH, pre_shared_key).resumption_binder_key
    computed = TLS::KeySchedule.finished_verify_data(HASH, binder_key, @transcript.digest_with(prefix, HASH))
    binder = Bytes.new(@binder_bytesize, 0x00_u8)
    computed[0, Math.min(computed.size, binder.size)].copy_to(binder)
    binder[0] ^= 0x01_u8 if @is_corrupting_binder
    binder.copy_to(message + (message.size - binder.size))
    message
  end
end

# Runs Beryl's `ServerHandshake` directly with an optional deterministic clock
# against a configured `PskScriptedClient`.
private def run_psk_server_handshake(
  server_context : TLS::Context::Server,
  ticket : Bytes? = nil,
  pre_shared_key : Bytes? = nil,
  now_unix_milliseconds : Proc(Int64) = -> { Time.utc.to_unix_ms },
  & : PskScriptedClient ->
) : {TLS::HandshakeOutcome | Exception, PskScriptedClient, Exception?}
  client_io, server_io = UNIXSocket.pair
  server_result = Channel(TLS::HandshakeOutcome | Exception).new(1)
  spawn do
    record_layer = TLS::RecordLayer.new(server_io, server_context.limits)
    begin
      outcome = TLS::ServerHandshake.new(record_layer, server_context, now_unix_milliseconds).perform
      server_result.send(outcome)
    rescue error : TLS::Error
      record_layer.write_alert(TLS::AlertLevel::Fatal, error.alert_description) rescue nil
      server_result.send(error)
    rescue error
      server_result.send(error)
    ensure
      server_io.close
    end
  end
  client = PskScriptedClient.new(client_io)
  yield client
  client_error = begin
    client.perform(ticket, pre_shared_key)
    nil
  rescue error
    error
  end
  server = begin
    server_result.receive
  ensure
    client_io.close
  end
  {server, client, client_error}
end

# A minimal TLS 1.3 server that lets each spec shape the Certificate message
# (request context and entry count) sent to Beryl's client (#120) or send a
# 1-byte cookie HelloRetryRequest (#115).
private class ServerCertificateScriptedServer
  HASH  = TLS::HashAlgorithm::SHA256
  SUITE = TLS::CipherSuite::TLS_AES_128_GCM_SHA256

  property certificate_request_context : Bytes = Bytes.empty
  property is_sending_empty_certificate : Bool = false
  property hrr_cookie : Bytes? = nil
  getter echoed_cookie : Bytes? = nil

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

    if cookie = @hrr_cookie
      hrr = Messages::ServerHello.new(Messages::HELLO_RETRY_REQUEST_RANDOM, client_hello.legacy_session_id, SUITE.value, [
        Messages::Extension.new(TLS::ExtensionType::SupportedVersions.value, ExtensionCodec.encode_selected_version(TLS::ProtocolVersion::TLS_1_3)),
        Messages::Extension.new(TLS::ExtensionType::Cookie.value, ExtensionCodec.encode_cookie(cookie)),
      ]).encode
      @record_layer.write_handshake(hrr)
      @record_layer.flush
      @transcript.replace_with_message_hash(HASH)
      @transcript.add(hrr)

      second_message = @record_layer.read_handshake_message
      client_hello = Messages::ClientHello.decode(Messages.unwrap(second_message)[1])
      if echoed = client_hello.extension(TLS::ExtensionType::Cookie)
        @echoed_cookie = ExtensionCodec.decode_cookie(echoed)
      end
      @transcript.add(second_message)
    end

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

    write_and_record(Messages::EncryptedExtensions.new([] of Messages::Extension).encode)
    list_of_entries = if @is_sending_empty_certificate
                        [] of Messages::CertificateEntry
                      else
                        [Messages::CertificateEntry.new(@certified_key.list_of_certificates.first.encoded, [] of Messages::Extension)]
                      end
    write_and_record(Messages::CertificateMessage.new(@certificate_request_context, list_of_entries).encode)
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

private def run_server_cert_handshake(& : ServerCertificateScriptedServer ->) : {TLS::Socket::Client | Exception, ServerCertificateScriptedServer, Exception?}
  client_io, server_io = UNIXSocket.pair
  server = ServerCertificateScriptedServer.new(server_io)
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
    TLS::Socket::Client.new(client_io, TlsHarness.client_context, sync_close: true, hostname: "localhost")
  rescue error
    client_io.close
    error
  end
  server_error = server_result.receive
  {client, server, server_error}
end

# Builds a TrustStore whose distinct subject names occupy exactly *target_bytesize*
# bytes in the `certificate_authorities` vector (sum of `subject.encoded.size + 2`).
private def build_trust_store_of_authorities_bytesize(target_bytesize : Int32) : Beryl::Certificates::TrustStore
  signer = TlsHarness.authority.private_key
  public_key_info = TestCertificateAuthority.p256_public_key_info(signer.public_key)
  extensions = [
    TestCertificateAuthority.extension("2.5.29.19", true, DerWriter.sequence(DerWriter.element(0x01_u8, Bytes[0xFF]))),
  ]
  not_before = Time.utc - 1.day
  not_after = Time.utc + 30.days
  build_cert = ->(common_name : String) : Beryl::Certificates::Certificate do
    TestCertificateAuthority.build(
      issuer_name: common_name, subject_name: common_name,
      subject_public_key_info: public_key_info, extensions: extensions,
      not_before: not_before, not_after: not_after, signer: signer,
    )
  end

  certificates = [] of Beryl::Certificates::Certificate
  total = 0
  index = 0
  # Each 100-byte CN yields a 113-byte DER subject -> 115 bytes with its 2-byte length.
  while target_bytesize - total > 125
    prefix = "ca-%04d-" % index
    cn = prefix + ("x" * (100 - prefix.bytesize))
    cert = build_cert.call(cn)
    certificates << cert
    total += cert.subject.encoded.size + 2
    index += 1
  end

  # Tune the final CN length so total equals target_bytesize exactly.
  # For a short UTF-8 CN (length <= 114), subject.encoded.size == 13 + cn.bytesize.
  remaining = target_bytesize - total
  final_cn_length = remaining - 15
  final_cn = "final-" + ("z" * (final_cn_length - 6))
  final_cert = build_cert.call(final_cn)
  certificates << final_cert
  total += final_cert.subject.encoded.size + 2
  total.should eq(target_bytesize)

  Beryl::Certificates::TrustStore.new(certificates)
end

describe "Beryl::TLS RFC 8446 PSK, Cookie, CertificateAuthorities, and Certificate limits" do
  describe "ExtensionCodec.decode_u16_list (RFC 8446 §4.2.3, §4.2.7, #110)" do
    it "decodes 2 and 65,534 bytes and refuses 0, 1, 3, and 65,535 bytes (decode_error)" do
      ExtensionCodec.decode_u16_list(ExtensionCodec.encode_u16_list([0x001D_u16])).should eq([0x001D_u16])

      max_values = Array(UInt16).new(32_767, 0x0403_u16)
      encoded_max = ExtensionCodec.encode_u16_list(max_values)
      encoded_max.size.should eq(2 + 65_534)
      ExtensionCodec.decode_u16_list(encoded_max).should eq(max_values)

      expect_tls_error(TLS::AlertDescription::DecodeError, /\Aa vector of 0 bytes, below its minimum of 2\z/) do
        ExtensionCodec.decode_u16_list(Bytes[0x00, 0x00])
      end
      expect_tls_error(TLS::AlertDescription::DecodeError, /\Aa vector of 1 bytes, below its minimum of 2\z/) do
        ExtensionCodec.decode_u16_list(Bytes[0x00, 0x01, 0x00])
      end

      [3, 65_535].each do |odd_length|
        payload = Bytes[(odd_length >> 8).to_u8, (odd_length & 0xFF).to_u8] + Bytes.new(odd_length, 0x04_u8)
        expect_tls_error(TLS::AlertDescription::DecodeError, /\Aan odd-length list\z/) do
          ExtensionCodec.decode_u16_list(payload)
        end
      end
    end
  end

  describe "psk_key_exchange_modes limits (RFC 8446 §4.2.9, #111)" do
    it "decodes 1 and 255 bytes, refuses 0 bytes (decode_error), resumes with psk_dhe_ke, and falls back for psk_ke alone" do
      expect_tls_error(TLS::AlertDescription::DecodeError, /\Aa vector of 0 bytes, below its minimum of 1\z/) do
        ExtensionCodec.decode_psk_modes(Bytes[0])
      end

      max_modes = Bytes.new(255, TLS::PskKeyExchangeMode::PskKe.value)
      max_modes[254] = TLS::PskKeyExchangeMode::PskDheKe.value
      ExtensionCodec.decode_psk_modes(ExtensionCodec.encode_psk_modes(Bytes[TLS::PskKeyExchangeMode::PskDheKe.value]))
        .should eq(Bytes[TLS::PskKeyExchangeMode::PskDheKe.value])
      ExtensionCodec.decode_psk_modes(ExtensionCodec.encode_psk_modes(max_modes)).should eq(max_modes)

      server_context = TlsHarness.server_context
      fixed_now = 1_700_000_000_000_i64
      psk = Bytes.new(32, 0x42_u8)
      state = TLS::SealedSessionState.new(TLS::CipherSuite::TLS_AES_128_GCM_SHA256, psk, fixed_now, 60_u32, 0_u32, nil, "localhost")
      ticket = state.seal(server_context.ticket_key)

      # Smallest valid (1 byte [psk_dhe_ke]) and largest valid (255 bytes with psk_dhe_ke last) resume.
      [Bytes[TLS::PskKeyExchangeMode::PskDheKe.value], max_modes].each do |modes|
        outcome, client, client_error = run_psk_server_handshake(server_context, ticket, psk, -> { fixed_now }) do |scripted|
          scripted.psk_modes = modes
        end
        raise outcome if outcome.is_a?(Exception)
        raise client_error if client_error
        outcome.resumed?.should be_true
        client.resumed?.should be_true
      end

      # psk_ke alone falls back to a full handshake (no resumption).
      outcome, client, client_error = run_psk_server_handshake(server_context, ticket, psk, -> { fixed_now }) do |scripted|
        scripted.psk_modes = Bytes[TLS::PskKeyExchangeMode::PskKe.value]
      end
      raise outcome if outcome.is_a?(Exception)
      raise client_error if client_error
      outcome.resumed?.should be_false
      client.resumed?.should be_false
    end
  end

  describe "pre_shared_key structure and placement limits (RFC 8446 §4.2.11, #112)" do
    it "decodes minimum (7-byte identities, 33-byte binders) and 255-byte binder, refuses short fields (decode_error), and refuses mismatched counts or misplaced extension (illegal_parameter)" do
      smallest = ExtensionCodec.encode_client_pre_shared_key(
        [ExtensionCodec::PskIdentity.new(Bytes[0x01], 0_u32)],
        [Bytes.new(32, 0xAA_u8)],
      )
      ids, binders = ExtensionCodec.decode_client_pre_shared_key(smallest)
      ids.size.should eq(1)
      ids.first.identity.should eq(Bytes[0x01])
      binders.size.should eq(1)
      binders.first.size.should eq(32)

      largest_binder = ExtensionCodec.encode_client_pre_shared_key(
        [ExtensionCodec::PskIdentity.new(Bytes[0x01], 0_u32)],
        [Bytes.new(255, 0xBB_u8)],
      )
      _, max_binders = ExtensionCodec.decode_client_pre_shared_key(largest_binder)
      max_binders.first.size.should eq(255)

      # identities 6 bytes (one below minimum 7).
      short_identities = Bytes[0x00, 0x06] + Bytes.new(6, 0_u8) + Bytes[0x00, 0x21, 32] + Bytes.new(32, 0_u8)
      expect_tls_error(TLS::AlertDescription::DecodeError, /\Aa vector of 6 bytes, below its minimum of 7\z/) do
        ExtensionCodec.decode_client_pre_shared_key(short_identities)
      end

      # binders 32 bytes (one below minimum 33).
      short_binders = Bytes[0x00, 0x07, 0x00, 0x01, 0x01, 0, 0, 0, 0, 0x00, 0x20, 31] + Bytes.new(31, 0_u8)
      expect_tls_error(TLS::AlertDescription::DecodeError, /\Aa vector of 32 bytes, below its minimum of 33\z/) do
        ExtensionCodec.decode_client_pre_shared_key(short_binders)
      end

      # 31-byte binder entry inside a 33-byte binders list (one below minimum 32).
      short_binder_entry = Bytes[0x00, 0x07, 0x00, 0x01, 0x01, 0, 0, 0, 0, 0x00, 0x21, 31] + Bytes.new(32, 0_u8)
      expect_tls_error(TLS::AlertDescription::DecodeError, /\Aa vector of 31 bytes, below its minimum of 32\z/) do
        ExtensionCodec.decode_client_pre_shared_key(short_binder_entry)
      end

      # 0-byte identity inside an identities list >= 7 bytes.
      empty_identity = Bytes[0x00, 0x0C, 0x00, 0x00, 0, 0, 0, 0, 0x00, 0x00, 0, 0, 0, 0, 0x00, 0x21, 32] + Bytes.new(32, 0_u8)
      expect_tls_error(TLS::AlertDescription::DecodeError, /\Aa vector of 0 bytes, below its minimum of 1\z/) do
        ExtensionCodec.decode_client_pre_shared_key(empty_identity)
      end

      # 2 identities with 1 binder -> illegal_parameter.
      mismatched = ExtensionCodec.encode_client_pre_shared_key(
        [ExtensionCodec::PskIdentity.new(Bytes[1], 0_u32), ExtensionCodec::PskIdentity.new(Bytes[2], 0_u32)],
        [Bytes.new(32, 0xAA_u8)],
      )
      expect_tls_error(TLS::AlertDescription::IllegalParameter, /\A2 PSK identities and 1 binders\z/) do
        ExtensionCodec.decode_client_pre_shared_key(mismatched)
      end

      # pre_shared_key not the last extension -> server raises illegal_parameter.
      server_context = TlsHarness.server_context
      psk = Bytes.new(32, 0x42_u8)
      state = TLS::SealedSessionState.new(TLS::CipherSuite::TLS_AES_128_GCM_SHA256, psk, Time.utc.to_unix_ms, 60_u32, 0_u32, nil, "localhost")
      ticket = state.seal(server_context.ticket_key)
      outcome, _, client_error = run_psk_server_handshake(server_context, ticket, psk) do |scripted|
        scripted.is_placing_psk_before_last = true
      end
      if outcome.is_a?(TLS::Error)
        outcome.message.should eq("pre_shared_key is not the last extension")
        outcome.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
      else
        fail "expected Beryl::TLS::Error, got #{outcome.inspect}"
      end
      if client_error.is_a?(TLS::PeerAlert)
        client_error.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
      else
        fail "expected Beryl::TLS::PeerAlert, got #{client_error.inspect}"
      end
    end
  end

  describe "PSK binder verification limits (RFC 8446 §4.2.11.2, #113)" do
    it "resumes on a valid 32-byte binder, refuses 31 bytes (decode_error), skips 33 bytes (full handshake), and refuses a 1-bit flipped binder (decrypt_error)" do
      server_context = TlsHarness.server_context
      fixed_now = 1_700_000_000_000_i64
      psk = Bytes.new(32, 0x55_u8)
      state = TLS::SealedSessionState.new(TLS::CipherSuite::TLS_AES_128_GCM_SHA256, psk, fixed_now, 60_u32, 0_u32, nil, "localhost")
      ticket = state.seal(server_context.ticket_key)

      # Valid 32-byte binder under SHA-256 -> resumed.
      outcome, client, client_error = run_psk_server_handshake(server_context, ticket, psk, -> { fixed_now }) { }
      raise outcome if outcome.is_a?(Exception)
      raise client_error if client_error
      outcome.resumed?.should be_true
      client.resumed?.should be_true

      # 31-byte binder -> codec decode_error (binders list is 32 bytes < 33).
      outcome, _, client_error = run_psk_server_handshake(server_context, ticket, psk, -> { fixed_now }) do |scripted|
        scripted.binder_bytesize = 31
      end
      if outcome.is_a?(TLS::Error)
        outcome.message.should eq("a vector of 32 bytes, below its minimum of 33")
        outcome.alert_description.should eq(TLS::AlertDescription::DecodeError)
      else
        fail "expected Beryl::TLS::Error, got #{outcome.inspect}"
      end
      if client_error.is_a?(TLS::PeerAlert)
        client_error.alert_description.should eq(TLS::AlertDescription::DecodeError)
      else
        fail "expected Beryl::TLS::PeerAlert, got #{client_error.inspect}"
      end

      # 33-byte binder under SHA-256 -> identity skipped, full handshake.
      outcome, client, client_error = run_psk_server_handshake(server_context, ticket, psk, -> { fixed_now }) do |scripted|
        scripted.binder_bytesize = 33
      end
      raise outcome if outcome.is_a?(Exception)
      raise client_error if client_error
      outcome.resumed?.should be_false
      client.resumed?.should be_false

      # 32-byte binder with one bit flipped -> decrypt_error.
      outcome, _, client_error = run_psk_server_handshake(server_context, ticket, psk, -> { fixed_now }) do |scripted|
        scripted.is_corrupting_binder = true
      end
      if outcome.is_a?(TLS::Error)
        outcome.message.should eq("a PSK binder does not verify")
        outcome.alert_description.should eq(TLS::AlertDescription::DecryptError)
      else
        fail "expected Beryl::TLS::Error, got #{outcome.inspect}"
      end
      if client_error.is_a?(TLS::PeerAlert)
        client_error.alert_description.should eq(TLS::AlertDescription::DecryptError)
      else
        fail "expected Beryl::TLS::PeerAlert, got #{client_error.inspect}"
      end
    end
  end

  describe "ticket age bounds (RFC 8446 §4.6.1, §8.3, #114)" do
    it "resumes at age 0 ms and lifetime*1000 - 1 ms, and falls back to full handshake at -1 ms and lifetime*1000 ms" do
      server_context = TlsHarness.server_context
      fixed_now = 1_700_000_000_000_i64
      lifetime_seconds = 10_u32
      lifetime_ms = lifetime_seconds.to_i64 * 1000
      psk = Bytes.new(32, 0x77_u8)

      [
        {0_i64, true},
        {lifetime_ms - 1, true},
        {-1_i64, false},
        {lifetime_ms, false},
      ].each do |age_ms, expected_resumed|
        issued_at = fixed_now - age_ms
        state = TLS::SealedSessionState.new(TLS::CipherSuite::TLS_AES_128_GCM_SHA256, psk, issued_at, lifetime_seconds, 0_u32, nil, "localhost")
        ticket = state.seal(server_context.ticket_key)
        outcome, client, client_error = run_psk_server_handshake(server_context, ticket, psk, -> { fixed_now }) { }
        raise outcome if outcome.is_a?(Exception)
        raise client_error if client_error
        outcome.resumed?.should eq(expected_resumed)
        client.resumed?.should eq(expected_resumed)
      end
    end
  end

  describe "cookie length and unsolicited cookie limits (RFC 8446 §4.2.2, #115)" do
    it "handles 1-byte and 65,535-byte cookies, refuses 0-byte cookie (decode_error), and refuses an unsolicited cookie (illegal_parameter)" do
      ExtensionCodec.decode_cookie(ExtensionCodec.encode_cookie(Bytes[0x42])).should eq(Bytes[0x42])

      max_cookie = Bytes.new(65_535, 0xCD_u8)
      ExtensionCodec.decode_cookie(ExtensionCodec.encode_cookie(max_cookie)).should eq(max_cookie)

      expect_raises(ArgumentError, /\Aa vector of 65536 bytes in a two-byte length\z/) do
        ExtensionCodec.encode_cookie(Bytes.new(65_536, 0xCD_u8))
      end
      expect_tls_error(TLS::AlertDescription::DecodeError, /\Aa vector of 0 bytes, below its minimum of 1\z/) do
        ExtensionCodec.decode_cookie(Bytes[0x00, 0x00])
      end

      # Client echoes a 1-byte cookie from HelloRetryRequest.
      client, server, server_error = run_server_cert_handshake { |scripted| scripted.hrr_cookie = Bytes[0x42] }
      begin
        raise client if client.is_a?(Exception)
        raise server_error if server_error
        server.echoed_cookie.should eq(Bytes[0x42])
      ensure
        client.close if client.is_a?(TLS::Socket::Client) && !client.closed?
      end

      # Server refuses an unsolicited cookie in the second ClientHello.
      server_context = TlsHarness.server_context
      server_context.list_of_groups = [TLS::NamedGroup::Secp256r1]
      outcome, _, client_error = run_psk_server_handshake(server_context) do |scripted|
        scripted.list_of_supported_groups = [TLS::NamedGroup::X25519.value, TLS::NamedGroup::Secp256r1.value]
        scripted.is_adding_unsolicited_cookie_after_hrr = true
      end
      if outcome.is_a?(TLS::Error)
        outcome.message.should eq("a cookie the server did not send")
        outcome.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
      else
        fail "expected Beryl::TLS::Error, got #{outcome.inspect}"
      end
      if client_error.is_a?(TLS::PeerAlert)
        client_error.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
      else
        fail "expected Beryl::TLS::PeerAlert, got #{client_error.inspect}"
      end
    end
  end

  describe "ExtensionCodec.decode_certificate_authorities (RFC 8446 §4.2.4, #116)" do
    it "decodes 3-byte (1-byte name) and 65,535-byte (65,533-byte name) lists, and refuses 0-byte, 2-byte, and empty-name entries (decode_error)" do
      smallest = ExtensionCodec.encode_certificate_authorities([Bytes[0x30]])
      smallest.should eq(Bytes[0x00, 0x03, 0x00, 0x01, 0x30])
      ExtensionCodec.decode_certificate_authorities(smallest).should eq([Bytes[0x30]])

      largest_name = Bytes.new(65_533, 0x30_u8)
      largest = ExtensionCodec.encode_certificate_authorities([largest_name])
      largest.size.should eq(2 + 65_535)
      ExtensionCodec.decode_certificate_authorities(largest).should eq([largest_name])

      expect_tls_error(TLS::AlertDescription::DecodeError, /\Aa vector of 0 bytes, below its minimum of 3\z/) do
        ExtensionCodec.decode_certificate_authorities(Bytes[0x00, 0x00])
      end
      expect_tls_error(TLS::AlertDescription::DecodeError, /\Aa vector of 2 bytes, below its minimum of 3\z/) do
        ExtensionCodec.decode_certificate_authorities(Bytes[0x00, 0x02, 0x00, 0x00])
      end
      # 4-byte list containing two 0-byte names passes the outer minimum of 3, fails the inner minimum of 1.
      expect_tls_error(TLS::AlertDescription::DecodeError, /\Aa vector of 0 bytes, below its minimum of 1\z/) do
        ExtensionCodec.decode_certificate_authorities(Bytes[0x00, 0x04, 0x00, 0x00, 0x00, 0x00])
      end
    end
  end

  describe "Server CertificateRequest authorities size limit (RFC 8446 §4.2.4, §4.3.2, #117)" do
    it "sends certificate_authorities for 1 name and exact 16,384 bytes, and omits it for 0 bytes and 16,385 bytes" do
      inspect_certificate_request = ->(trust_store : Beryl::Certificates::TrustStore) : Messages::CertificateRequest do
        server_context = TlsHarness.server_context
        server_context.client_verify_mode = TLS::ClientVerifyMode::Optional
        server_context.client_trust_store = trust_store
        server_context.largest_certificate_authorities_bytesize.should eq(16_384)

        client_io, server_io = UNIXSocket.pair
        server_result = Channel(TLS::Socket::Server | Exception).new(1)
        spawn do
          server_result.send(TLS::Socket::Server.new(server_io, server_context, sync_close: true))
        rescue error
          server_io.close
          server_result.send(error)
        end
        peer = ClientCertificatePeer.new(client_io)
        peer.handshake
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
        peer.certificate_request.should_not be_nil
      end

      # 0 bytes (empty trust store): CertificateRequest sent without certificate_authorities.
      empty_request = inspect_certificate_request.call(Beryl::Certificates::TrustStore.new([] of Beryl::Certificates::Certificate))
      empty_request.extension(TLS::ExtensionType::CertificateAuthorities).should be_nil

      # Smallest valid (1 authority): extension sent.
      one_request = inspect_certificate_request.call(TlsHarness.authority.trust_store)
      one_ext = one_request.extension(TLS::ExtensionType::CertificateAuthorities).should_not be_nil
      ExtensionCodec.decode_certificate_authorities(one_ext).should eq([TlsHarness.authority.certificate.subject.encoded])

      # Largest valid (exact 16,384 bytes): extension sent.
      exact_max_request = inspect_certificate_request.call(build_trust_store_of_authorities_bytesize(16_384))
      exact_max_ext = exact_max_request.extension(TLS::ExtensionType::CertificateAuthorities).should_not be_nil
      exact_max_ext.size.should eq(2 + 16_384)

      # One step above (exact 16,385 bytes): extension omitted, CertificateRequest still sent.
      over_max_request = inspect_certificate_request.call(build_trust_store_of_authorities_bytesize(16_385))
      over_max_request.extension(TLS::ExtensionType::CertificateAuthorities).should be_nil
    end
  end

  describe "CertificateMessage count and size limits (RFC 8446 §4.4.2, #118, #119)" do
    it "decodes 0..10 entries and 0..65,536-byte lists, refuses 0-byte cert_data (decode_error), and refuses 11 entries or 65,537 bytes (bad_certificate)" do
      # Smallest valid list: 0 entries (0-byte certificate_list).
      empty_msg = Messages::CertificateMessage.new(Bytes.empty, [] of Messages::CertificateEntry)
      Messages::CertificateMessage.decode(Messages.unwrap(empty_msg.encode)[1]).list_of_entries.should be_empty

      # Smallest non-empty entry: 1 entry with 1-byte cert_data.
      one_entry = Messages::CertificateMessage.new(Bytes.empty, [Messages::CertificateEntry.new(Bytes[0x30], [] of Messages::Extension)])
      decoded_one = Messages::CertificateMessage.decode(Messages.unwrap(one_entry.encode)[1])
      decoded_one.list_of_entries.size.should eq(1)
      decoded_one.list_of_entries.first.certificate_data.should eq(Bytes[0x30])

      # Largest valid count: 10 entries.
      ten_entries = Array(Messages::CertificateEntry).new(10) { |i| Messages::CertificateEntry.new(Bytes[i.to_u8], [] of Messages::Extension) }
      ten_msg = Messages::CertificateMessage.new(Bytes.empty, ten_entries)
      Messages::CertificateMessage.decode(Messages.unwrap(ten_msg.encode)[1]).list_of_entries.size.should eq(10)

      # One step above count: 11 entries -> bad_certificate.
      eleven_entries = Array(Messages::CertificateEntry).new(11) { |i| Messages::CertificateEntry.new(Bytes[i.to_u8], [] of Messages::Extension) }
      eleven_msg = Messages::CertificateMessage.new(Bytes.empty, eleven_entries)
      expect_tls_error(TLS::AlertDescription::BadCertificate, /\Amore than 10 certificates\z/) do
        Messages::CertificateMessage.decode(Messages.unwrap(eleven_msg.encode)[1])
      end

      # One step below cert_data: 0-byte cert_data -> decode_error.
      zero_cert_data = Messages::CertificateMessage.new(Bytes.empty, [Messages::CertificateEntry.new(Bytes.empty, [] of Messages::Extension)])
      expect_tls_error(TLS::AlertDescription::DecodeError, /\Aa vector of 0 bytes, below its minimum of 1\z/) do
        Messages::CertificateMessage.decode(Messages.unwrap(zero_cert_data.encode)[1])
      end

      # Largest valid certificate_list size: exact 65,536 bytes (3-byte cert len + 65,531 data + 2-byte empty extensions).
      max_list_entry = Messages::CertificateEntry.new(Bytes.new(65_531, 0x30_u8), [] of Messages::Extension)
      max_list_body = Messages.unwrap(Messages::CertificateMessage.new(Bytes.empty, [max_list_entry]).encode)[1]
      # 1 byte context len + 3 bytes list len + 65,536 bytes list.
      max_list_body.size.should eq(1 + 3 + 65_536)
      Messages::CertificateMessage.decode(max_list_body).list_of_entries.first.certificate_data.size.should eq(65_531)

      # One step above certificate_list size: exact 65,537 bytes -> bad_certificate.
      over_list_entry = Messages::CertificateEntry.new(Bytes.new(65_532, 0x30_u8), [] of Messages::Extension)
      over_list_body = Messages.unwrap(Messages::CertificateMessage.new(Bytes.empty, [over_list_entry]).encode)[1]
      over_list_body.size.should eq(1 + 3 + 65_537)
      expect_tls_error(TLS::AlertDescription::BadCertificate, /\Aa certificate list of 65537 bytes\z/) do
        Messages::CertificateMessage.decode(over_list_body)
      end
    end
  end

  describe "Client server Certificate request context and non-empty check (RFC 8446 §4.4.2, #120)" do
    it "accepts 0-byte context with 1 entry, refuses 0 entries (decode_error), and refuses 1-byte context (illegal_parameter)" do
      # Smallest valid: 0-byte context, 1 entry.
      client, _, server_error = run_server_cert_handshake { }
      begin
        raise client if client.is_a?(Exception)
        raise server_error if server_error
      ensure
        client.close if client.is_a?(TLS::Socket::Client) && !client.closed?
      end

      # One step below entries: 0 entries -> decode_error.
      client, _, server_error = run_server_cert_handshake { |scripted| scripted.is_sending_empty_certificate = true }
      begin
        if client.is_a?(TLS::Error)
          client.message.should eq("the server sent an empty Certificate")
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

      # One step above context: 1-byte certificate_request_context -> illegal_parameter.
      client, _, server_error = run_server_cert_handshake { |scripted| scripted.certificate_request_context = Bytes[0x01] }
      begin
        if client.is_a?(TLS::Error)
          client.message.should eq("a server Certificate with a request context")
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
end
