require "./messages/handshake_messages"
require "./messages/extension_codec"
require "./context"

module Beryl::TLS
  # :nodoc:
  #
  # The checks a server makes on a ClientHello and the parameters it
  # chooses from one: cipher suite, key exchange group and the client's
  # share for it, ALPN protocol, server name. Both the TLS server handshake
  # and the QUIC one (`Beryl::QUIC::ServerHandshake`) use it, so the two
  # can never choose differently. One instance serves one handshake: it
  # asks the ALPN chooser once and keeps the answer for a second
  # ClientHello. The transport it serves decides whether the
  # `quic_transport_parameters` extension belongs in a ClientHello.
  class NegotiateParametersFromClientHello
    alias ExtensionCodec = Messages::ExtensionCodec

    # What carries the handshake: TLS records over a byte stream, or QUIC
    # CRYPTO frames (RFC 9001).
    enum Transport
      TCP
      QUIC
    end

    # The choices made from one ClientHello.
    record Selection,
      cipher_suite : CipherSuite,
      group : NamedGroup,
      client_key_share : Bytes?,
      alpn_protocol : String?,
      server_name : String?,
      peer_record_size_limit : Int32?

    @list_of_alpn_protocols_to_offer : Array(String)? = nil

    def initialize(@context : Context::Server, *, @transport : Transport)
    end

    # The checks on any ClientHello (§4.1.2, §4.2, §9.2, and RFC 9001
    # §8.2 over TCP).
    def check_client_hello(client_hello : Messages::ClientHello) : Nil
      # SSL 3.0 and older are never negotiated (Appendix D.5), so such a
      # legacy_version is no TLS 1.3 ClientHello.
      if client_hello.legacy_version < ProtocolVersion::TLS_1_0
        raise Error.new("a ClientHello with legacy_version #{client_hello.legacy_version}", AlertDescription::ProtocolVersion)
      end
      versions_contents = client_hello.extension(ExtensionType::SupportedVersions)
      unless versions_contents && ExtensionCodec.decode_client_supported_versions(versions_contents).includes?(ProtocolVersion::TLS_1_3)
        raise Error.new("the client does not offer TLS 1.3", AlertDescription::ProtocolVersion)
      end
      unless client_hello.legacy_compression_methods == Bytes[0]
        raise Error.new("a TLS 1.3 ClientHello with compression methods other than null", AlertDescription::IllegalParameter)
      end
      list_of_extensions = client_hello.list_of_extensions
      list_of_extensions.each_with_index do |extension, index|
        if extension.type_value == ExtensionType::PreSharedKey.value && index != list_of_extensions.size - 1
          raise Error.new("pre_shared_key is not the last extension", AlertDescription::IllegalParameter)
        end
      end
      # quic_transport_parameters has no meaning outside QUIC, so a TLS
      # server over TCP refuses it (RFC 9001 §8.2). The QUIC server requires
      # it, in `Beryl::QUIC::ServerHandshake`.
      if @transport.tcp? && client_hello.has_extension?(ExtensionType::QuicTransportParameters)
        raise Error.new("quic_transport_parameters in a ClientHello over TCP", AlertDescription::UnsupportedExtension)
      end
      has_key_share = client_hello.has_extension?(ExtensionType::KeyShare)
      has_groups = client_hello.has_extension?(ExtensionType::SupportedGroups)
      if has_key_share != has_groups
        raise Error.new("key_share and supported_groups must come together", AlertDescription::MissingExtension)
      end
      if client_hello.has_extension?(ExtensionType::PreSharedKey) && !client_hello.has_extension?(ExtensionType::PskKeyExchangeModes)
        raise Error.new("pre_shared_key without psk_key_exchange_modes", AlertDescription::MissingExtension)
      end
      if !client_hello.has_extension?(ExtensionType::PreSharedKey) && !client_hello.has_extension?(ExtensionType::SignatureAlgorithms)
        raise Error.new("no signature_algorithms", AlertDescription::MissingExtension)
      end
      raise Error.new("no key_share: Beryl requires (EC)DHE", AlertDescription::MissingExtension) unless has_key_share
      # Decoding checks each list's structure.
      client_hello.extension(ExtensionType::SignatureAlgorithms).try { |contents| ExtensionCodec.decode_u16_list(contents) }
      client_hello.extension(ExtensionType::SignatureAlgorithmsCert).try { |contents| ExtensionCodec.decode_u16_list(contents) }
      client_hello.extension(ExtensionType::PskKeyExchangeModes).try { |contents| ExtensionCodec.decode_psk_modes(contents) }
      client_hello.extension(ExtensionType::ServerName).try { |contents| ExtensionCodec.decode_server_name(contents) }
    end

    # The second ClientHello must be the first with the changes §4.1.2
    # allows: a new key share, the cookie, no early_data, new binders.
    def check_second_client_hello(first : Messages::ClientHello, second : Messages::ClientHello) : Nil
      unless first.random == second.random && first.legacy_session_id == second.legacy_session_id &&
             first.list_of_cipher_suites == second.list_of_cipher_suites
        raise Error.new("the second ClientHello changes more than the HelloRetryRequest allows", AlertDescription::IllegalParameter)
      end
      if second.has_extension?(ExtensionType::EarlyData)
        raise Error.new("early_data in the second ClientHello", AlertDescription::IllegalParameter)
      end
      if second.has_extension?(ExtensionType::Cookie)
        raise Error.new("a cookie the server did not send", AlertDescription::IllegalParameter)
      end
      unless first.legacy_version == second.legacy_version && first.legacy_compression_methods == second.legacy_compression_methods
        raise Error.new("the second ClientHello changes more than the HelloRetryRequest allows", AlertDescription::IllegalParameter)
      end
      # The same extensions in the same order and with the same contents,
      # apart from the changes §4.1.2 allows: a new key_share, pre_shared_key
      # recomputed or dropped, early_data dropped, padding resized.
      unless comparable_extensions(first) == comparable_extensions(second)
        raise Error.new("the second ClientHello changes its extensions beyond what the HelloRetryRequest allows", AlertDescription::IllegalParameter)
      end
    end

    private def comparable_extensions(client_hello : Messages::ClientHello) : Array({UInt16, Bytes})
      list = [] of {UInt16, Bytes}
      client_hello.list_of_extensions.each do |extension|
        case extension.type?
        when ExtensionType::PreSharedKey, ExtensionType::EarlyData, ExtensionType::Padding
          next
        when ExtensionType::KeyShare
          list << {extension.type_value, Bytes.empty}
        else
          list << {extension.type_value, extension.contents}
        end
      end
      list
    end

    # The suite, group, ALPN and name from *client_hello*. When
    # *previous* is given (the second ClientHello), its suite and group
    # are kept.
    def select_parameters(client_hello : Messages::ClientHello, previous : Selection?) : Selection
      cipher_suite = if previous
                       previous.cipher_suite
                     else
                       @context.list_of_cipher_suites.find { |suite| client_hello.list_of_cipher_suites.includes?(suite.value) } ||
                         raise Error.new("no cipher suite in common", AlertDescription::HandshakeFailure)
                     end
      unless client_hello.list_of_cipher_suites.includes?(cipher_suite.value)
        raise Error.new("the second ClientHello drops the selected suite", AlertDescription::IllegalParameter)
      end

      list_of_client_groups = ExtensionCodec.decode_u16_list(client_hello.extension(ExtensionType::SupportedGroups) || Bytes.empty)
      # A set, so every share is checked against the groups in linear time.
      client_group_values = list_of_client_groups.to_set
      list_of_shares = ExtensionCodec.decode_client_key_shares(client_hello.extension(ExtensionType::KeyShare) || Bytes.empty)
      list_of_shares.each do |share|
        unless client_group_values.includes?(share.group_value)
          raise Error.new("a key share for group #{share.group_value}, which supported_groups does not list", AlertDescription::IllegalParameter)
        end
      end
      group, share = if previous
                       entry = list_of_shares.find { |candidate| candidate.group_value == previous.group.value }
                       unless entry && list_of_shares.size == 1
                         raise Error.new("the second ClientHello must carry one share, for #{previous.group}", AlertDescription::IllegalParameter)
                       end
                       {previous.group, entry.key_exchange}
                     else
                       choose_group(client_group_values, list_of_shares)
                     end

      alpn_protocol = nil
      if contents = client_hello.extension(ExtensionType::ApplicationLayerProtocolNegotiation)
        list_of_offered = ExtensionCodec.decode_protocol_names(contents)
        list_of_server_protocols = list_of_alpn_protocols_to_offer
        unless list_of_server_protocols.empty?
          alpn_protocol = list_of_server_protocols.find { |protocol| list_of_offered.includes?(protocol) } ||
                          raise Error.new("no ALPN protocol in common", AlertDescription::NoApplicationProtocol)
        end
      end
      server_name = client_hello.extension(ExtensionType::ServerName).try { |contents| ExtensionCodec.decode_server_name(contents) }
      record_size_limit = client_hello.extension(ExtensionType::RecordSizeLimit).try { |contents| ExtensionCodec.decode_record_size_limit(contents) }
      Selection.new(cipher_suite, group, share, alpn_protocol, server_name, record_size_limit)
    end

    # The ALPN protocols this handshake selects from, in order of
    # preference: what `Context::Server#alpn_protocol_chooser` returns, asked
    # once per handshake (a second ClientHello repeats the first one's ALPN
    # list), or `list_of_alpn_protocols` when no chooser is set. A chooser
    # that raises ends the handshake with internal_error.
    private def list_of_alpn_protocols_to_offer : Array(String)
      @list_of_alpn_protocols_to_offer ||= if chooser = @context.alpn_protocol_chooser
                                             begin
                                               chooser.call
                                             rescue error
                                               raise Error.new("the ALPN protocol chooser raised: #{error.message}", AlertDescription::InternalError)
                                             end
                                           else
                                             @context.list_of_alpn_protocols
                                           end
    end

    # The group for the first ClientHello and the client's share for it, or
    # nil for the share when a HelloRetryRequest must ask for one.
    #
    # The server's order decides. When the first of its groups that the
    # client lists is post-quantum, it is chosen even without a share. Otherwise
    # the first of its groups the client sent a share for is chosen, which saves
    # a round trip, and only when there is none does the first group the client
    # lists get a HelloRetryRequest.
    private def choose_group(client_group_values : Set(UInt16), list_of_shares : Array(ExtensionCodec::KeyShareEntry)) : {NamedGroup, Bytes?}
      first_supported_group = @context.list_of_groups.find { |candidate| client_group_values.includes?(candidate.value) } ||
                              raise Error.new("no key exchange group in common", AlertDescription::HandshakeFailure)
      share_by_group_value = list_of_shares.to_h { |entry| {entry.group_value, entry.key_exchange} }
      if first_supported_group.post_quantum?
        return {first_supported_group, share_by_group_value[first_supported_group.value]?}
      end
      shared_group = @context.list_of_groups.find { |candidate| share_by_group_value.has_key?(candidate.value) }
      if shared_group
        {shared_group, share_by_group_value[shared_group.value]}
      else
        {first_supported_group, nil}
      end
    end
  end
end
