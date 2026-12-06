require "../tls"
require "./encryption_level"
require "./handshake_error"
require "./packet_protection"
require "./installed_keys"

module Beryl::QUIC
  # The server side of the TLS 1.3 handshake QUIC runs (RFC 9001 §4),
  # sans-IO: CRYPTO bytes go in per encryption level, and CRYPTO bytes to
  # send and the packet protection of each new level come out. One
  # instance runs one handshake.
  #
  # ```
  # handshake = Beryl::QUIC::ServerHandshake.new(context, local_transport_parameters)
  # handshake.receive_crypto_data(Beryl::QUIC::EncryptionLevel::Initial, client_crypto_bytes)
  # handshake.take_crypto_data_to_send(Beryl::QUIC::EncryptionLevel::Initial)   # the ServerHello
  # handshake.take_list_of_installed_keys                                       # Handshake, then Application
  # handshake.take_crypto_data_to_send(Beryl::QUIC::EncryptionLevel::Handshake) # EncryptedExtensions to Finished
  # ```
  #
  # It makes the same choices as `TLS::ServerHandshake` from the same
  # context (both use `TLS::NegotiateParametersFromClientHello`): cipher
  # suite, key exchange group with at most one HelloRetryRequest,
  # certificate by server name, ALPN. On top it enforces what RFC 9001 §8
  # asks of a server: an ALPN protocol must be agreed, the client must send
  # `quic_transport_parameters`, and `legacy_session_id` must be empty. It
  # authenticates with a certificate on every handshake: it resumes no
  # session, accepts no 0-RTT data (it never echoes early_data) and issues
  # no session tickets. QUIC has no record layer, so there is no
  # change_cipher_spec, record_size_limit or KeyUpdate message.
  #
  # Any failure raises `HandshakeError`; the handshake is over then, and
  # every later call to `receive_crypto_data` raises again.
  class ServerHandshake
    alias ExtensionCodec = TLS::Messages::ExtensionCodec
    alias Selection = TLS::NegotiateParametersFromClientHello::Selection

    # Where the handshake stands; each stage reads CRYPTO data at one level.
    private enum Stage
      ReadingClientHello
      ReadingSecondClientHello
      ReadingClientFinished
      Complete
      Failed
    end

    # The transport parameters the client sent, unparsed (RFC 9001 §8.2):
    # set once its ClientHello was read. They are authenticated only when
    # the handshake completes.
    getter peer_transport_parameters : Bytes? = nil
    # The agreed ALPN protocol, set once the ClientHello was read.
    getter alpn_protocol : String? = nil
    # The server name the client asked for, if any.
    getter server_name : String? = nil

    @stage = Stage::ReadingClientHello
    @transcript = TLS::TranscriptHash.new
    @secrets = TLS::HandshakeSecrets.new
    @list_of_received_bytes_by_level : Array(IO::Memory) = Array.new(EncryptionLevel.values.size) { IO::Memory.new }
    @list_of_bytes_to_send_by_level : Array(IO::Memory) = Array.new(EncryptionLevel.values.size) { IO::Memory.new }
    @list_of_installed_keys = [] of InstalledKeys
    @first_client_hello : TLS::Messages::ClientHello? = nil
    @first_selection : Selection? = nil
    @cipher_suite : TLS::CipherSuite? = nil
    @client_handshake_traffic_secret : Bytes? = nil

    # Starts a handshake that answers with *context*'s certificates,
    # groups, suites and ALPN protocols, and sends
    # *local_transport_parameters* (the encoded QUIC transport parameters,
    # RFC 9000 §18) in its EncryptedExtensions. Raises `ArgumentError` when
    # *context* asks for client certificates, which this handshake does
    # not request.
    def initialize(@context : TLS::Context::Server, @local_transport_parameters : Bytes)
      if @context.client_verify_mode.requests_certificate?
        raise ArgumentError.new("the QUIC server handshake does not request client certificates")
      end
      @randomness = @context.randomness
      @negotiation = TLS::NegotiateParametersFromClientHello.new(@context, transport: TLS::NegotiateParametersFromClientHello::Transport::QUIC)
    end

    # Takes the next contiguous CRYPTO bytes the client sent at *level*, in
    # order and in chunks of any size, and runs the handshake as far as
    # they allow. Raises `HandshakeError` when the handshake fails.
    def receive_crypto_data(level : EncryptionLevel, data : Bytes) : Nil
      if @stage.failed?
        raise HandshakeError.new("the handshake already failed", TLS::AlertDescription::InternalError)
      end
      received_bytes = @list_of_received_bytes_by_level[level.value]
      received_bytes.write(data)
      while message = take_whole_message(level)
        handle_message(level, message)
      end
    rescue error : HandshakeError
      end_in_failure
      raise error
    rescue error : TLS::Error
      end_in_failure
      raise HandshakeError.new(error.message || "the handshake failed", error.alert_description)
    rescue error : Crypto::Error | Certificates::Error
      end_in_failure
      raise HandshakeError.new(error.message || "the handshake failed", TLS::AlertDescription::InternalError)
    end

    # Returns the handshake bytes produced at *level* since the last call,
    # for the transport to send in CRYPTO frames; empty when there are
    # none.
    def take_crypto_data_to_send(level : EncryptionLevel) : Bytes
      bytes_to_send = @list_of_bytes_to_send_by_level[level.value]
      return Bytes.empty if bytes_to_send.size == 0
      bytes = bytes_to_send.to_slice.dup
      @list_of_bytes_to_send_by_level[level.value] = IO::Memory.new
      bytes
    end

    # Returns the packet protection installed since the last call, in the
    # order it became available: Handshake, then Application. The
    # Application keys come once the server's Finished is written; their
    # write side is usable at once, and their read side once `complete?`.
    def take_list_of_installed_keys : Array(InstalledKeys)
      list_of_keys = @list_of_installed_keys
      @list_of_installed_keys = [] of InstalledKeys
      list_of_keys
    end

    # Returns whether the client's Finished arrived and verified.
    def complete? : Bool
      @stage.complete?
    end

    # Wipes every secret the handshake still holds. A transport that gives
    # up on a handshake before it completes or fails calls this; a
    # completed or failed handshake has already wiped them. Packet
    # protection already taken belongs to the transport.
    def wipe : Nil
      @client_handshake_traffic_secret = nil
      @secrets.wipe
    end

    private def end_in_failure : Nil
      @stage = Stage::Failed
      wipe
      @list_of_installed_keys.each do |keys|
        keys.read_protection.wipe
        keys.write_protection.wipe
      end
      @list_of_installed_keys.clear
    end

    # Takes one whole handshake message from what arrived at *level*, or
    # returns nil while it is incomplete. A declared length over the
    # context's largest handshake message is refused before its body
    # arrives, so a level never buffers more than one largest message.
    private def take_whole_message(level : EncryptionLevel) : Bytes?
      received_bytes = @list_of_received_bytes_by_level[level.value]
      buffered = received_bytes.to_slice
      return nil if buffered.size < 4
      declared_bytesize = (buffered[1].to_i << 16) | (buffered[2].to_i << 8) | buffered[3].to_i
      if declared_bytesize > @context.limits.largest_handshake_message_bytesize
        raise HandshakeError.new("a handshake message of #{declared_bytesize} bytes", TLS::AlertDescription::IllegalParameter)
      end
      message_bytesize = 4 + declared_bytesize
      return nil if buffered.size < message_bytesize
      message = buffered[0, message_bytesize].dup
      remaining_bytes = IO::Memory.new
      remaining_bytes.write(buffered[message_bytesize..])
      @list_of_received_bytes_by_level[level.value] = remaining_bytes
      message
    end

    private def handle_message(level : EncryptionLevel, message : Bytes) : Nil
      # QUIC updates keys with the key phase bit instead (RFC 9001 §6).
      if TLS::Messages.unwrap(message)[0] == TLS::HandshakeType::KeyUpdate
        raise HandshakeError.new("a KeyUpdate message, which QUIC does not use", TLS::AlertDescription::UnexpectedMessage)
      end
      case @stage
      when Stage::ReadingClientHello
        expect_level(level, EncryptionLevel::Initial)
        handle_first_client_hello(message)
      when Stage::ReadingSecondClientHello
        expect_level(level, EncryptionLevel::Initial)
        handle_second_client_hello(message)
      when Stage::ReadingClientFinished
        expect_level(level, EncryptionLevel::Handshake)
        handle_client_finished(message)
      else
        raise HandshakeError.new("a handshake message at #{level} after the handshake completed", TLS::AlertDescription::UnexpectedMessage)
      end
    end

    private def expect_level(level : EncryptionLevel, expected_level : EncryptionLevel) : Nil
      return if level == expected_level
      raise HandshakeError.new("handshake data at #{level} where #{expected_level} was expected", TLS::AlertDescription::UnexpectedMessage)
    end

    private def handle_first_client_hello(message : Bytes) : Nil
      client_hello = decode_client_hello(message)
      selection = @negotiation.select_parameters(client_hello, nil)
      accept_quic_selection(selection)
      # The certificate for the name the client asked for; a name the
      # server does not serve is refused before any reply.
      @context.certified_key_for_server_name(selection.server_name)

      if selection.client_key_share
        answer_client_hello(client_hello, message, selection)
        return
      end

      # No share for the group the server wants: one HelloRetryRequest
      # (RFC 9846 §4.1.4). The client waits for it, so nothing may follow
      # the first ClientHello.
      ensure_level_is_consumed(EncryptionLevel::Initial, "data after the first ClientHello", TLS::AlertDescription::UnexpectedMessage, nil)
      @transcript.add(message)
      @transcript.replace_with_message_hash(selection.cipher_suite.hash_algorithm)
      hello_retry_request = TLS::Messages::ServerHello.new(TLS::Messages::HELLO_RETRY_REQUEST_RANDOM, client_hello.legacy_session_id,
        selection.cipher_suite.value, [
        TLS::Messages::Extension.new(TLS::ExtensionType::KeyShare.value, ExtensionCodec.encode_selected_group(selection.group.value)),
        TLS::Messages::Extension.new(TLS::ExtensionType::SupportedVersions.value, ExtensionCodec.encode_selected_version(TLS::ProtocolVersion::TLS_1_3)),
      ]).encode
      write_and_record(EncryptionLevel::Initial, hello_retry_request)
      @first_client_hello = client_hello
      @first_selection = selection
      @stage = Stage::ReadingSecondClientHello
    end

    private def handle_second_client_hello(message : Bytes) : Nil
      first_client_hello = @first_client_hello || raise HandshakeError.new("no first ClientHello")
      first_selection = @first_selection || raise HandshakeError.new("no first selection")
      second_client_hello = decode_client_hello(message)
      @negotiation.check_second_client_hello(first_client_hello, second_client_hello)
      second_selection = @negotiation.select_parameters(second_client_hello, first_selection)
      unless second_selection.client_key_share && second_selection.group == first_selection.group &&
             second_selection.cipher_suite == first_selection.cipher_suite
        raise HandshakeError.new("the second ClientHello does not answer the HelloRetryRequest", TLS::AlertDescription::IllegalParameter)
      end
      # The certificate was chosen by the first ClientHello's name.
      unless second_selection.server_name == first_selection.server_name
        raise HandshakeError.new("the second ClientHello names another server", TLS::AlertDescription::IllegalParameter)
      end
      accept_quic_selection(second_selection)
      @first_client_hello = nil
      @first_selection = nil
      answer_client_hello(second_client_hello, message, second_selection)
    end

    # Decodes a ClientHello and makes the TLS checks and RFC 9001's.
    private def decode_client_hello(message : Bytes) : TLS::Messages::ClientHello
      expect_type(message, TLS::HandshakeType::ClientHello)
      client_hello = TLS::Messages::ClientHello.decode(TLS::Messages.unwrap(message)[1])
      @negotiation.check_client_hello(client_hello)
      # The middlebox compatibility mode has no place in QUIC (§8.4).
      unless client_hello.legacy_session_id.empty?
        raise HandshakeError.new("a ClientHello with a legacy_session_id", TLS::AlertDescription::IllegalParameter,
          HandshakeError::PROTOCOL_VIOLATION)
      end
      transport_parameters = client_hello.extension(TLS::ExtensionType::QuicTransportParameters)
      unless transport_parameters
        raise HandshakeError.new("a ClientHello without quic_transport_parameters", TLS::AlertDescription::MissingExtension)
      end
      @peer_transport_parameters = transport_parameters.dup
      client_hello
    end

    # QUIC needs an agreed application protocol (§8.1).
    private def accept_quic_selection(selection : Selection) : Nil
      alpn_protocol = selection.alpn_protocol
      unless alpn_protocol
        raise HandshakeError.new("no ALPN protocol was agreed", TLS::AlertDescription::NoApplicationProtocol)
      end
      @alpn_protocol = alpn_protocol
      @server_name = selection.server_name
    end

    # Writes the ServerHello and the server's Handshake flight, and
    # installs the Handshake and Application keys.
    private def answer_client_hello(client_hello : TLS::Messages::ClientHello, message : Bytes, selection : Selection) : Nil
      cipher_suite = selection.cipher_suite
      hash = cipher_suite.hash_algorithm
      certified_key = @context.certified_key_for_server_name(selection.server_name)
      # The CertificateVerify scheme is chosen before the ServerHello, so a
      # client that offers none of this key's schemes is refused in the clear.
      list_of_offered_schemes = client_hello.extension(TLS::ExtensionType::SignatureAlgorithms).try { |contents| ExtensionCodec.decode_u16_list(contents) } || [] of UInt16
      certificate_scheme = certified_key.signature_scheme_for(list_of_offered_schemes) ||
                           raise HandshakeError.new("the client offers no signature scheme this server's key signs", TLS::AlertDescription::HandshakeFailure)
      @transcript.add(message)
      ensure_level_is_consumed(EncryptionLevel::Initial, "Initial data the handshake did not read when the Handshake keys arrived",
        TLS::AlertDescription::UnexpectedMessage, HandshakeError::PROTOCOL_VIOLATION)

      client_key_share = selection.client_key_share || raise HandshakeError.new("no client key share")
      key_exchange_response = TLS::KeyExchange.respond(selection.group, client_key_share, @randomness)
      shared_secret = @secrets.held(key_exchange_response.shared_secret)
      server_hello = TLS::Messages::ServerHello.new(@randomness.random_bytes(32), client_hello.legacy_session_id, cipher_suite.value, [
        TLS::Messages::Extension.new(TLS::ExtensionType::KeyShare.value, ExtensionCodec.encode_server_key_share(
          ExtensionCodec::KeyShareEntry.new(selection.group.value, key_exchange_response.server_key_exchange))),
        TLS::Messages::Extension.new(TLS::ExtensionType::SupportedVersions.value, ExtensionCodec.encode_selected_version(TLS::ProtocolVersion::TLS_1_3)),
      ]).encode
      write_and_record(EncryptionLevel::Initial, server_hello)

      schedule = @secrets.held(TLS::KeySchedule.new(hash))
      schedule.enter_handshake_stage(shared_secret)
      Crypto::SecretWiping.wipe(shared_secret)
      handshake_digest = @transcript.digest(hash)
      client_handshake_secret = @secrets.held(schedule.client_handshake_traffic_secret(handshake_digest))
      server_handshake_secret = @secrets.held(schedule.server_handshake_traffic_secret(handshake_digest))
      install_keys(EncryptionLevel::Handshake, cipher_suite, client_handshake_secret, server_handshake_secret)

      list_of_encrypted_extensions = [] of TLS::Messages::Extension
      if selection.server_name
        list_of_encrypted_extensions << TLS::Messages::Extension.new(TLS::ExtensionType::ServerName.value, Bytes.empty)
      end
      if alpn_protocol = selection.alpn_protocol
        list_of_encrypted_extensions << TLS::Messages::Extension.new(TLS::ExtensionType::ApplicationLayerProtocolNegotiation.value,
          ExtensionCodec.encode_protocol_names([alpn_protocol]))
      end
      list_of_encrypted_extensions << TLS::Messages::Extension.new(TLS::ExtensionType::QuicTransportParameters.value, @local_transport_parameters)
      write_and_record(EncryptionLevel::Handshake, TLS::Messages::EncryptedExtensions.new(list_of_encrypted_extensions).encode)

      list_of_entries = certified_key.list_of_certificates.map { |certificate| TLS::Messages::CertificateEntry.new(certificate.encoded, [] of TLS::Messages::Extension) }
      write_and_record(EncryptionLevel::Handshake, TLS::Messages::CertificateMessage.new(Bytes.empty, list_of_entries).encode)
      signed_content = TLS::Messages::CertificateVerify.signed_content(@transcript.digest(hash), is_server: true)
      signature = certified_key.sign(certificate_scheme, signed_content, @randomness)
      write_and_record(EncryptionLevel::Handshake, TLS::Messages::CertificateVerify.new(certificate_scheme.value, signature).encode)
      server_verify_data = TLS::KeySchedule.finished_verify_data(hash, server_handshake_secret, @transcript.digest(hash))
      write_and_record(EncryptionLevel::Handshake, TLS::Messages::Finished.new(server_verify_data).encode)

      schedule.enter_master_stage
      application_digest = @transcript.digest(hash)
      client_application_secret = @secrets.held(schedule.client_application_traffic_secret(application_digest))
      server_application_secret = @secrets.held(schedule.server_application_traffic_secret(application_digest))
      install_keys(EncryptionLevel::Application, cipher_suite, client_application_secret, server_application_secret)
      # No session tickets and no exporter, so the schedule has nothing
      # left to derive.
      schedule.wipe

      @cipher_suite = cipher_suite
      @client_handshake_traffic_secret = client_handshake_secret
      @stage = Stage::ReadingClientFinished
    end

    private def handle_client_finished(message : Bytes) : Nil
      cipher_suite = @cipher_suite || raise HandshakeError.new("no cipher suite was chosen")
      client_handshake_secret = @client_handshake_traffic_secret || raise HandshakeError.new("no client handshake secret")
      hash = cipher_suite.hash_algorithm
      expect_type(message, TLS::HandshakeType::Finished)
      finished = TLS::Messages::Finished.decode(TLS::Messages.unwrap(message)[1], hash.bytesize)
      unless TLS::KeySchedule.finished_matches?(hash, client_handshake_secret, @transcript.digest(hash), finished.verify_data)
        raise HandshakeError.new("the client's Finished does not verify", TLS::AlertDescription::DecryptError)
      end
      ensure_level_is_consumed(EncryptionLevel::Handshake, "Handshake data after the client's Finished",
        TLS::AlertDescription::UnexpectedMessage, HandshakeError::PROTOCOL_VIOLATION)
      @transcript.clear
      @stage = Stage::Complete
      wipe
    end

    private def install_keys(level : EncryptionLevel, cipher_suite : TLS::CipherSuite, client_secret : Bytes, server_secret : Bytes) : Nil
      read_protection = PacketProtection.new(cipher_suite, client_secret)
      write_protection = PacketProtection.new(cipher_suite, server_secret)
      @list_of_installed_keys << InstalledKeys.new(level, read_protection, write_protection)
    end

    private def write_and_record(level : EncryptionLevel, message : Bytes) : Nil
      @list_of_bytes_to_send_by_level[level.value].write(message)
      @transcript.add(message)
    end

    private def expect_type(message : Bytes, expected : TLS::HandshakeType) : Nil
      actual = TLS::Messages.unwrap(message)[0]
      unless actual == expected
        raise HandshakeError.new("#{actual || "an unknown handshake message"} arrived where #{expected} was expected", TLS::AlertDescription::UnexpectedMessage)
      end
    end

    # Raises unless every byte that arrived at *level* was read: a message
    # may not straddle a key change (RFC 9001 §4.1.3).
    private def ensure_level_is_consumed(level : EncryptionLevel, message : String, alert_description : TLS::AlertDescription,
                                         transport_error_code : UInt64?) : Nil
      return if @list_of_received_bytes_by_level[level.value].size == 0
      raise HandshakeError.new(message, alert_description, transport_error_code)
    end
  end
end
