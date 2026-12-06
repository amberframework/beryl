require "./messages/handshake_messages"
require "./messages/extension_codec"
require "./record_layer"
require "./transcript_hash"
require "./context"
require "./handshake_outcome"
require "./handshake_secrets"
require "./negotiate_parameters_from_client_hello"

module Beryl::TLS
  # The server side of a TLS 1.3 handshake (RFC 9846 §2, §4), run over a
  # `RecordLayer`. One instance runs one handshake.
  #
  # Beryl's server authenticates with its certificate (or a resumption
  # PSK with a fresh ECDHE exchange), never accepts 0-RTT data, and sends
  # at most one HelloRetryRequest. When `Context::Server#client_verify_mode`
  # asks for one, a full handshake sends a CertificateRequest and reads
  # the client's Certificate and CertificateVerify before its Finished
  # (§4.3.2, §4.4.2, §4.4.3); a resumed one carries the certificate chain
  # its ticket recorded.
  class ServerHandshake
    alias ExtensionCodec = Messages::ExtensionCodec

    # A ticket the server resumes: its state, the index of its identity in
    # the ClientHello, and the client certificate chain the connection
    # carries on.
    private record Resumption,
      state : SealedSessionState,
      identity_index : Int32,
      list_of_peer_certificates : Array(Certificates::Certificate)

    alias Selection = NegotiateParametersFromClientHello::Selection

    @transcript = TranscriptHash.new
    @has_sent_change_cipher_spec = false
    @secrets = HandshakeSecrets.new

    def initialize(@record_layer : RecordLayer, @context : Context::Server)
      @randomness = @context.randomness
      @negotiation = NegotiateParametersFromClientHello.new(@context, transport: NegotiateParametersFromClientHello::Transport::TCP)
    end

    # Runs the handshake. Every secret it derived and does not hand on is
    # wiped when it ends, and on failure the ones it would have handed on
    # too.
    def perform : HandshakeOutcome
      outcome = run_handshake
      @secrets.complete
      outcome
    ensure
      @secrets.wipe
    end

    private def run_handshake : HandshakeOutcome
      # The compatibility change_cipher_spec may come only after the first
      # ClientHello (RFC 9846 §5).
      @record_layer.is_change_cipher_spec_allowed = false
      client_hello_message = @record_layer.read_handshake_message
      @record_layer.is_change_cipher_spec_allowed = true
      expect_type(client_hello_message, HandshakeType::ClientHello)
      client_hello = Messages::ClientHello.decode(Messages.unwrap(client_hello_message)[1])
      @negotiation.check_client_hello(client_hello)
      selection = select_parameters_and_record_size_limit(client_hello, nil)
      # The certificate for the name the client asked for. A second
      # ClientHello repeats the first one's server_name, so this holds for
      # both; a name the server does not serve is refused before any reply.
      certified_key = @context.certified_key_for_server_name(selection.server_name)
      refuse_early_data(client_hello, after_hello_retry_request: false)

      unless selection.client_key_share
        # No share for the group the server wants: one HelloRetryRequest
        # (§4.1.4). The client waits for it, so the first ClientHello ends
        # its record.
        unless @record_layer.handshake_buffer_empty?
          raise Error.new("data after the first ClientHello in its record", AlertDescription::UnexpectedMessage)
        end
        @transcript.add(client_hello_message)
        @transcript.replace_with_message_hash(selection.cipher_suite.hash_algorithm)
        hello_retry_request = Messages::ServerHello.new(Messages::HELLO_RETRY_REQUEST_RANDOM, client_hello.legacy_session_id,
          selection.cipher_suite.value, [
          Messages::Extension.new(ExtensionType::KeyShare.value, ExtensionCodec.encode_selected_group(selection.group.value)),
          Messages::Extension.new(ExtensionType::SupportedVersions.value, ExtensionCodec.encode_selected_version(ProtocolVersion::TLS_1_3)),
        ]).encode
        @record_layer.write_handshake(hello_retry_request)
        send_change_cipher_spec_once if client_hello.legacy_session_id.size > 0
        @record_layer.flush
        @transcript.add(hello_retry_request)
        refuse_early_data(client_hello, after_hello_retry_request: true)

        second_message = @record_layer.read_handshake_message
        expect_type(second_message, HandshakeType::ClientHello)
        second_hello = Messages::ClientHello.decode(Messages.unwrap(second_message)[1])
        @negotiation.check_client_hello(second_hello)
        @negotiation.check_second_client_hello(client_hello, second_hello)
        second_selection = select_parameters_and_record_size_limit(second_hello, selection)
        unless second_selection.client_key_share && second_selection.group == selection.group && second_selection.cipher_suite == selection.cipher_suite
          raise Error.new("the second ClientHello does not answer the HelloRetryRequest", AlertDescription::IllegalParameter)
        end
        # The certificate was chosen by the first ClientHello's name, so the
        # second must name the same server (or, like the first, none).
        unless second_selection.server_name == selection.server_name
          raise Error.new("the second ClientHello names another server", AlertDescription::IllegalParameter)
        end
        client_hello, client_hello_message, selection = second_hello, second_message, second_selection
        @record_layer.is_skipping_plaintext_early_data = false
        @record_layer.early_data_skip_budget = 0
      end

      hash = selection.cipher_suite.hash_algorithm
      resumption = find_resumable_session(client_hello, client_hello_message, selection)
      resumed_state = resumption.try(&.state)
      selected_identity = resumption.try(&.identity_index)
      # The CertificateVerify scheme is chosen before the ServerHello, so a
      # client that offers none of this key's schemes is refused in the clear.
      certificate_scheme = nil
      client_certificate_verifier = nil
      unless resumed_state
        if @context.client_verify_mode.requests_certificate?
          client_certificate_verifier = @context.client_certificate_verifier
        end
        list_of_offered_schemes = client_hello.extension(ExtensionType::SignatureAlgorithms).try { |contents| ExtensionCodec.decode_u16_list(contents) } || [] of UInt16
        certificate_scheme = certified_key.signature_scheme_for(list_of_offered_schemes) ||
                             raise Error.new("the client offers no signature scheme this server's key signs", AlertDescription::HandshakeFailure)
      end
      @transcript.add(client_hello_message)

      # The server's share is computed from the client's, as a KEM needs.
      client_key_share = selection.client_key_share || raise Error.new("no client key share")
      key_exchange_response = KeyExchange.respond(selection.group, client_key_share, @randomness)
      shared_secret = @secrets.held(key_exchange_response.shared_secret)
      list_of_server_hello_extensions = [
        Messages::Extension.new(ExtensionType::KeyShare.value, ExtensionCodec.encode_server_key_share(
          ExtensionCodec::KeyShareEntry.new(selection.group.value, key_exchange_response.server_key_exchange))),
      ]
      if selected_identity
        list_of_server_hello_extensions << Messages::Extension.new(ExtensionType::PreSharedKey.value, ExtensionCodec.encode_selected_identity(selected_identity))
      end
      list_of_server_hello_extensions << Messages::Extension.new(ExtensionType::SupportedVersions.value, ExtensionCodec.encode_selected_version(ProtocolVersion::TLS_1_3))
      server_hello = Messages::ServerHello.new(@randomness.random_bytes(32), client_hello.legacy_session_id,
        selection.cipher_suite.value, list_of_server_hello_extensions).encode
      @record_layer.write_handshake(server_hello)
      send_change_cipher_spec_once if client_hello.legacy_session_id.size > 0
      @transcript.add(server_hello)

      schedule = @secrets.held(KeySchedule.new(hash, resumed_state.try(&.resumption_pre_shared_key)))
      resumed_state.try { |state| @secrets.held(state.resumption_pre_shared_key) }
      schedule.enter_handshake_stage(shared_secret)
      Crypto::SecretWiping.wipe(shared_secret)
      handshake_digest = @transcript.digest(hash)
      client_handshake_secret = @secrets.held(schedule.client_handshake_traffic_secret(handshake_digest))
      server_handshake_secret = @secrets.held(schedule.server_handshake_traffic_secret(handshake_digest))
      @record_layer.write_protection = RecordProtection.new(selection.cipher_suite, server_handshake_secret)

      list_of_encrypted_extensions = [] of Messages::Extension
      if selection.server_name && resumed_state.nil?
        list_of_encrypted_extensions << Messages::Extension.new(ExtensionType::ServerName.value, Bytes.empty)
      end
      if alpn_protocol = selection.alpn_protocol
        list_of_encrypted_extensions << Messages::Extension.new(ExtensionType::ApplicationLayerProtocolNegotiation.value,
          ExtensionCodec.encode_protocol_names([alpn_protocol]))
      end
      if selection.peer_record_size_limit
        list_of_encrypted_extensions << Messages::Extension.new(ExtensionType::RecordSizeLimit.value,
          ExtensionCodec.encode_record_size_limit(@context.limits.record_size_limit))
      end
      write_and_record(Messages::EncryptedExtensions.new(list_of_encrypted_extensions).encode)
      write_and_record(build_certificate_request) if client_certificate_verifier

      if scheme = certificate_scheme
        entries = certified_key.list_of_certificates.map { |certificate| Messages::CertificateEntry.new(certificate.encoded, [] of Messages::Extension) }
        write_and_record(Messages::CertificateMessage.new(Bytes.empty, entries).encode)
        content = Messages::CertificateVerify.signed_content(@transcript.digest(hash), is_server: true)
        signature = certified_key.sign(scheme, content, @randomness)
        write_and_record(Messages::CertificateVerify.new(scheme.value, signature).encode)
      end
      write_and_record(Messages::Finished.new(KeySchedule.finished_verify_data(hash, server_handshake_secret, @transcript.digest(hash))).encode)

      schedule.enter_master_stage
      application_digest = @transcript.digest(hash)
      client_application_secret = @secrets.handed_on(schedule.client_application_traffic_secret(application_digest))
      server_application_secret = @secrets.handed_on(schedule.server_application_traffic_secret(application_digest))
      exporter_master_secret = @secrets.handed_on(schedule.exporter_master_secret(application_digest))
      @record_layer.write_protection = RecordProtection.new(selection.cipher_suite, server_application_secret)
      @record_layer.flush

      install_read_protection(RecordProtection.new(selection.cipher_suite, client_handshake_secret))
      @record_layer.is_accepting_plaintext_alerts = true
      first_client_message = @record_layer.read_handshake_message
      @record_layer.is_accepting_plaintext_alerts = false
      list_of_peer_certificates = resumption.try(&.list_of_peer_certificates) || [] of Certificates::Certificate
      finished_message = if verifier = client_certificate_verifier
                           list_of_peer_certificates = read_client_certificate(first_client_message, hash, verifier)
                           @record_layer.read_handshake_message
                         else
                           first_client_message
                         end
      expect_type(finished_message, HandshakeType::Finished)
      finished = Messages::Finished.decode(Messages.unwrap(finished_message)[1], hash.bytesize)
      unless KeySchedule.finished_matches?(hash, client_handshake_secret, @transcript.digest(hash), finished.verify_data)
        raise Error.new("the client's Finished does not verify", AlertDescription::DecryptError)
      end
      @transcript.add(finished_message)
      install_read_protection(RecordProtection.new(selection.cipher_suite, client_application_secret))
      @record_layer.is_change_cipher_spec_allowed = false
      @record_layer.early_data_skip_budget = 0

      resumption_master_secret = @secrets.handed_on(schedule.resumption_master_secret(@transcript.digest(hash)))
      @transcript.clear

      outcome = HandshakeOutcome.new(selection.cipher_suite, client_application_secret, server_application_secret,
        exporter_master_secret, resumption_master_secret, selection.alpn_protocol, selection.server_name,
        list_of_peer_certificates, !resumed_state.nil?, selection.peer_record_size_limit, selection.group)
      send_session_tickets(client_hello, outcome)
      outcome
    end

    # The CertificateRequest of a full handshake (§4.3.2): an empty
    # context, the CertificateVerify schemes this server checks, and the
    # names of the client trust store's roots when they fit the context's
    # limit.
    private def build_certificate_request : Bytes
      list_of_schemes = CertificateVerifier::LIST_OF_VERIFIED_SIGNATURE_SCHEMES.map(&.value)
      list_of_certificate_schemes = list_of_schemes + [SignatureScheme::RsaPkcs1Sha256, SignatureScheme::RsaPkcs1Sha384, SignatureScheme::RsaPkcs1Sha512].map(&.value)
      list_of_extensions = [
        Messages::Extension.new(ExtensionType::SignatureAlgorithms.value, ExtensionCodec.encode_u16_list(list_of_schemes)),
        Messages::Extension.new(ExtensionType::SignatureAlgorithmsCert.value, ExtensionCodec.encode_u16_list(list_of_certificate_schemes)),
      ]
      if trust_store = @context.client_trust_store
        list_of_names = trust_store.list_of_certificates.map(&.subject.encoded).reject(&.empty?).uniq
        names_bytesize = list_of_names.sum { |name| name.size + 2 }
        if 0 < names_bytesize <= @context.largest_certificate_authorities_bytesize
          list_of_extensions << Messages::Extension.new(ExtensionType::CertificateAuthorities.value,
            ExtensionCodec.encode_certificate_authorities(list_of_names))
        end
      end
      Messages::CertificateRequest.new(Bytes.empty, list_of_extensions).encode
    end

    # Reads the client's Certificate in *message* and, when it holds a
    # chain, verifies the chain with *verifier* and reads and checks the
    # CertificateVerify that follows (§4.4.2, §4.4.3). Returns the chain,
    # empty when the client sent none and the mode allows that.
    private def read_client_certificate(message : Bytes, hash : HashAlgorithm, verifier : CertificateVerifier) : Array(Certificates::Certificate)
      expect_type(message, HandshakeType::Certificate)
      certificate_message = Messages::CertificateMessage.decode(Messages.unwrap(message)[1],
        largest_count: @context.limits.largest_certificate_count,
        largest_bytesize: @context.limits.largest_certificate_chain_bytesize)
      unless certificate_message.certificate_request_context.empty?
        raise Error.new("a client Certificate whose context is not the CertificateRequest's", AlertDescription::IllegalParameter)
      end
      if certificate_message.list_of_entries.empty?
        if @context.client_verify_mode.required?
          raise Error.new("the client sent no certificate, and this server requires one", AlertDescription::CertificateRequired)
        end
        @transcript.add(message)
        return [] of Certificates::Certificate
      end

      list_of_certificates = certificate_message.list_of_entries.map do |entry|
        # The CertificateRequest asks for no extension a CertificateEntry
        # may answer (§4.4.2).
        if extension = entry.list_of_extensions.first?
          raise Error.new("the extension #{extension.type_value} on a client certificate, which the server did not ask for", AlertDescription::UnsupportedExtension)
        end
        Certificates::Certificate.new(entry.certificate_data)
      rescue error : Certificates::Error
        raise Error.new("a client certificate does not parse: #{error.message}", AlertDescription::BadCertificate)
      end
      leaf = list_of_certificates.first
      # A leaf whose key usage leaves out digitalSignature cannot sign
      # CertificateVerify (§4.4.2.2), whatever the verifier decides.
      if (key_usage = leaf.key_usage) && !key_usage.digital_signature?
        raise Error.new("the client certificate's key usage leaves out digitalSignature", AlertDescription::BadCertificate)
      end
      verifier.verify_chain(list_of_certificates, nil)
      @transcript.add(message)

      certificate_verify_message = @record_layer.read_handshake_message
      expect_type(certificate_verify_message, HandshakeType::CertificateVerify)
      certificate_verify = Messages::CertificateVerify.decode(Messages.unwrap(certificate_verify_message)[1])
      scheme = SignatureScheme.from_value?(certificate_verify.signature_scheme_value)
      unless scheme && CertificateVerifier::LIST_OF_VERIFIED_SIGNATURE_SCHEMES.includes?(scheme)
        raise Error.new("the client signed with scheme #{certificate_verify.signature_scheme_value}, which was not requested", AlertDescription::IllegalParameter)
      end
      # A scheme for another key type (or another curve) is a wrong
      # parameter rather than a bad signature.
      unless CertificateVerifier.scheme_fits_key?(leaf, scheme)
        raise Error.new("the client signed with #{scheme}, which its certificate's key does not sign with", AlertDescription::IllegalParameter)
      end
      content = Messages::CertificateVerify.signed_content(@transcript.digest(hash), is_server: false)
      unless verifier.verify_signature(leaf, scheme, content, certificate_verify.signature)
        raise Error.new("the client's CertificateVerify does not verify", AlertDescription::DecryptError)
      end
      @transcript.add(certificate_verify_message)
      list_of_certificates
    end

    private def write_and_record(message : Bytes) : Nil
      @record_layer.write_handshake(message)
      @transcript.add(message)
    end

    private def expect_type(message : Bytes, expected : HandshakeType) : Nil
      actual = Messages.unwrap(message)[0]
      unless actual == expected
        raise Error.new("#{actual || "an unknown handshake message"} arrived where #{expected} was expected", AlertDescription::UnexpectedMessage)
      end
    end

    private def install_read_protection(protection : RecordProtection) : Nil
      unless @record_layer.handshake_buffer_empty?
        raise Error.new("a handshake message straddles a key change", AlertDescription::UnexpectedMessage)
      end
      @record_layer.read_protection = protection
    end

    private def send_change_cipher_spec_once : Nil
      return if @has_sent_change_cipher_spec
      @record_layer.write_change_cipher_spec
      @has_sent_change_cipher_spec = true
    end

    # Selects the parameters from *client_hello* (see
    # `NegotiateParametersFromClientHello#select_parameters`) and fits the
    # records this server writes to the client's record_size_limit.
    private def select_parameters_and_record_size_limit(client_hello : Messages::ClientHello, previous : Selection?) : Selection
      selection = @negotiation.select_parameters(client_hello, previous)
      if limit = selection.peer_record_size_limit
        @record_layer.largest_outgoing_fragment_bytesize = Math.min(RecordLayer::LARGEST_FRAGMENT_BYTESIZE, limit - 1)
      end
      selection
    end

    # Beryl never accepts 0-RTT. A client that sent early_data has its
    # early records skipped, within the budget (§4.2.10).
    private def refuse_early_data(client_hello : Messages::ClientHello, *, after_hello_retry_request : Bool) : Nil
      return unless client_hello.has_extension?(ExtensionType::EarlyData)
      @record_layer.early_data_skip_budget = @context.limits.largest_skipped_early_data_bytesize
      @record_layer.is_skipping_plaintext_early_data = after_hello_retry_request
    end

    # Returns the first offered ticket this server sealed and can resume
    # with, or nil for a full handshake. A binder that does not verify ends
    # the handshake (§4.2.11).
    private def find_resumable_session(client_hello : Messages::ClientHello, message : Bytes, selection : Selection) : Resumption?
      contents = client_hello.extension(ExtensionType::PreSharedKey)
      return nil unless contents
      list_of_identities, list_of_binders = ExtensionCodec.decode_client_pre_shared_key(contents)
      modes = ExtensionCodec.decode_psk_modes(client_hello.extension(ExtensionType::PskKeyExchangeModes) || Bytes.empty)
      return nil unless modes.includes?(PskKeyExchangeMode::PskDheKe.value)

      hash = selection.cipher_suite.hash_algorithm
      now_milliseconds = Time.utc.to_unix_ms
      list_of_identities.each_with_index do |identity, index|
        state = SealedSessionState.open(identity.identity, @context.ticket_key)
        next unless state
        next unless state.cipher_suite.hash_algorithm == hash
        # A ticket from the future (another process's clock, or a forged
        # issue time under a shared key) is never resumed.
        age_milliseconds = now_milliseconds - state.issued_at_unix_milliseconds
        next unless 0 <= age_milliseconds < state.lifetime_seconds.to_i64 * 1000
        next unless state.server_name == selection.server_name
        list_of_peer_certificates = peer_certificates_to_resume(state)
        next unless list_of_peer_certificates
        binder = list_of_binders[index]
        next unless binder.size == hash.bytesize
        prefix = message[0, Messages::ClientHello.binder_prefix_bytesize(message, list_of_binders)]
        schedule = KeySchedule.new(hash, state.resumption_pre_shared_key)
        binder_key = schedule.resumption_binder_key
        is_binder_valid = KeySchedule.finished_matches?(hash, binder_key, @transcript.digest_with(prefix, hash), binder)
        Crypto::SecretWiping.wipe(binder_key)
        schedule.wipe
        raise Error.new("a PSK binder does not verify", AlertDescription::DecryptError) unless is_binder_valid
        return Resumption.new(state, index, list_of_peer_certificates)
      end
      nil
    end

    # The client chain a resumed connection carries, or nil when *state*
    # may not be resumed under this context's client certificate mode: a
    # server that requires a certificate resumes only a session that had
    # one, and a chain is verified again (the trust store may have changed,
    # or the leaf expired). A server that asks for no certificate carries
    # none on.
    private def peer_certificates_to_resume(state : SealedSessionState) : Array(Certificates::Certificate)?
      mode = @context.client_verify_mode
      return [] of Certificates::Certificate unless mode.requests_certificate?
      if state.list_of_peer_certificate_data.empty?
        return mode.required? ? nil : [] of Certificates::Certificate
      end
      list_of_certificates = state.list_of_peer_certificate_data.map { |data| Certificates::Certificate.new(data) }
      @context.client_certificate_verifier.verify_chain(list_of_certificates, nil)
      list_of_certificates
    rescue Certificates::Error | CertificateRejected
      nil
    end

    private def send_session_tickets(client_hello : Messages::ClientHello, outcome : HandshakeOutcome) : Nil
      return unless @context.session_tickets_enabled?
      modes = client_hello.extension(ExtensionType::PskKeyExchangeModes).try { |contents| ExtensionCodec.decode_psk_modes(contents) }
      return unless modes && modes.includes?(PskKeyExchangeMode::PskDheKe.value)
      list_of_peer_certificate_data = outcome.list_of_peer_certificates.map(&.encoded)
      return if list_of_peer_certificate_data.sum(&.size) > SealedSessionState::LARGEST_PEER_CERTIFICATES_BYTESIZE
      hash = outcome.cipher_suite.hash_algorithm
      lifetime = Math.min(@context.ticket_lifetime.total_seconds.to_u32, SealedSessionState::LONGEST_LIFETIME_SECONDS)
      @context.session_ticket_count.times do |count|
        nonce = Bytes[count.to_u8]
        pre_shared_key = KeySchedule.resumption_pre_shared_key(hash, outcome.resumption_master_secret, nonce)
        age_add = IO::ByteFormat::BigEndian.decode(UInt32, @randomness.random_bytes(4))
        state = SealedSessionState.new(outcome.cipher_suite, pre_shared_key, Time.utc.to_unix_ms, lifetime, age_add,
          outcome.alpn_protocol, outcome.server_name, list_of_peer_certificate_data)
        ticket = state.seal(@context.ticket_key)
        Crypto::SecretWiping.wipe(pre_shared_key)
        @record_layer.write_handshake(Messages::NewSessionTicket.new(lifetime, age_add, nonce, ticket).encode)
      end
      @record_layer.flush
    end
  end
end
