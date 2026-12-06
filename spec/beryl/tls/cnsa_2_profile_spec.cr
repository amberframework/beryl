require "../../spec_helper"

private alias TLS = Beryl::TLS
private alias KeyKind = TestCertificateAuthority::KeyKind
private alias Authority = TestCertificateAuthority::Authority
private alias Messages = Beryl::TLS::Messages
private alias ExtensionCodec = Beryl::TLS::Messages::ExtensionCodec

# The CNSA 2.0 profile for TLS 1.3 (draft-becker-cnsa2-tls-profile-07), as
# `Context#require_cnsa_2_profile` applies it: one example per rule, named
# by the section it comes from.

private AES_256_GCM = TLS::CipherSuite::TLS_AES_256_GCM_SHA384
private MLKEM1024   = TLS::NamedGroup::MLKEM1024
private MLDSA87     = TLS::SignatureScheme::MlDsa87

# A server context held to the profile, with an ML-DSA-87 leaf under the
# ML-DSA-87 *authority*.
private def profile_server(authority : Authority) : TLS::Context::Server
  context = TLS::Context::Server.new
  context.certified_key = authority.issue(KeyKind::MlDsa87)
  context.require_cnsa_2_profile
  context
end

# A client context held to the profile that trusts *authority*.
private def profile_client(authority : Authority) : TLS::Context::Client
  context = TLS::Context::Client.new
  context.trust_store = authority.trust_store
  context.require_cnsa_2_profile
  context
end

# A client context that offers what the profile names, in the lists given,
# without being held to the profile itself.
private def plain_client(authority : Authority, *, list_of_cipher_suites = [AES_256_GCM], list_of_groups = [MLKEM1024],
                         list_of_signature_schemes = [MLDSA87]) : TLS::Context::Client
  context = TLS::Context::Client.new
  context.trust_store = authority.trust_store
  context.list_of_cipher_suites = list_of_cipher_suites
  context.list_of_groups = list_of_groups
  context.list_of_key_share_groups = list_of_groups
  context.list_of_signature_schemes = list_of_signature_schemes
  context
end

# A server context that accepts what the profile names, without being held
# to the profile itself, presenting *certified_key*.
private def plain_server(certified_key : TLS::CertifiedKey) : TLS::Context::Server
  context = TLS::Context::Server.new
  context.certified_key = certified_key
  context.list_of_cipher_suites = [AES_256_GCM]
  context.list_of_groups = [MLKEM1024]
  context
end

private def post_quantum_authority : Authority
  Authority.new("Beryl Test Root ML-DSA-87", key_kind: KeyKind::MlDsa87)
end

# The first ClientHello a client with *client_context* sends, decoded.
private def first_client_hello(client_context : TLS::Context::Client) : Messages::ClientHello
  scripted = TlsHarness::ScriptedIO.new(Bytes.empty)
  expect_raises(IO::EOFError) do
    TLS::Socket::Client.new(scripted, client_context, hostname: "localhost")
  end
  record = scripted.output.to_slice
  length = (record[3].to_i << 8) | record[4].to_i
  Messages::ClientHello.decode(Messages.unwrap(record[5, length])[1])
end

private def extension_of(hello : Messages::ClientHello, type : TLS::ExtensionType) : Bytes
  hello.extension(type) || fail "the ClientHello has no #{type} extension"
end

private def alert_of(result : TLS::Socket::Client | TLS::Socket::Server | Exception) : TLS::AlertDescription
  (result.should be_a(TLS::Error)).alert_description
end

private def connected(client_result, server_result) : {TLS::Socket::Client, TLS::Socket::Server}
  {client_result.should(be_a(TLS::Socket::Client)), server_result.should(be_a(TLS::Socket::Server))}
end

# Sends a line each way, so the client also reads the server's tickets.
private def exchange_lines(client : TLS::Socket::Client, server : TLS::Socket::Server) : Nil
  client.print "ping\n"
  client.flush
  server.gets.should eq("ping")
  server.print "pong\n"
  server.flush
  client.gets.should eq("pong")
end

describe "Beryl::TLS CNSA 2.0 profile" do
  context "the settings it applies" do
    it "sets a client's suites, groups, key shares and signature schemes to the one value each that the profile names" do
      context = TLS::Context::Client.new
      context.requires_cnsa_2_profile?.should be_false
      context.require_cnsa_2_profile
      context.requires_cnsa_2_profile?.should be_true
      context.list_of_cipher_suites.should eq([AES_256_GCM])
      context.list_of_groups.should eq([MLKEM1024])
      context.list_of_key_share_groups.should eq([MLKEM1024])
      context.list_of_signature_schemes.should eq([MLDSA87])
      context.cnsa_2_profile_violation.should be_nil
    end

    it "sets a server's suites, groups and signature schemes likewise" do
      context = profile_server(post_quantum_authority)
      context.list_of_cipher_suites.should eq([AES_256_GCM])
      context.list_of_groups.should eq([MLKEM1024])
      context.list_of_signature_schemes.should eq([MLDSA87])
      context.cnsa_2_profile_violation.should be_nil
    end

    it "names the values of the draft" do
      TLS::Cnsa2Profile::CIPHER_SUITE.value.should eq(0x1302)
      TLS::Cnsa2Profile::GROUP.value.should eq(0x0202)
      TLS::Cnsa2Profile::SIGNATURE_SCHEME.value.should eq(0x0906)
    end
  end

  context "a client's ClientHello" do
    it "offers TLS 1.3 alone (§6)" do
      hello = first_client_hello(profile_client(post_quantum_authority))
      ExtensionCodec.decode_client_supported_versions(extension_of(hello, TLS::ExtensionType::SupportedVersions)).should eq([0x0304_u16])
    end

    it "offers TLS_AES_256_GCM_SHA384 first and alone (§7.1)" do
      hello = first_client_hello(profile_client(post_quantum_authority))
      hello.list_of_cipher_suites.should eq([0x1302_u16])
    end

    it "lists ML-KEM-1024 first and alone in supported_groups (§7.2.1)" do
      hello = first_client_hello(profile_client(post_quantum_authority))
      ExtensionCodec.decode_u16_list(extension_of(hello, TLS::ExtensionType::SupportedGroups)).should eq([0x0202_u16])
    end

    it "sends an ML-KEM-1024 encapsulation key first and alone in key_share (§7.2.2)" do
      hello = first_client_hello(profile_client(post_quantum_authority))
      list_of_shares = ExtensionCodec.decode_client_key_shares(extension_of(hello, TLS::ExtensionType::KeyShare))
      list_of_shares.map(&.group_value).should eq([0x0202_u16])
      list_of_shares.first.key_exchange.size.should eq(Beryl::Crypto::V1::MLKEM1024::ENCAPSULATION_KEY_SIZE)
    end

    it "lists mldsa87 first and alone in signature_algorithms (§8.1) and in signature_algorithms_cert (§8.2)" do
      hello = first_client_hello(profile_client(post_quantum_authority))
      ExtensionCodec.decode_u16_list(extension_of(hello, TLS::ExtensionType::SignatureAlgorithms)).should eq([0x0906_u16])
      ExtensionCodec.decode_u16_list(extension_of(hello, TLS::ExtensionType::SignatureAlgorithmsCert)).should eq([0x0906_u16])
    end

    it "asks for psk_dhe_ke alone (§9, §10) and sends no early_data extension (§12)" do
      hello = first_client_hello(profile_client(post_quantum_authority))
      ExtensionCodec.decode_psk_modes(extension_of(hello, TLS::ExtensionType::PskKeyExchangeModes)).should eq(Bytes[TLS::PskKeyExchangeMode::PskDheKe.value])
      hello.extension(TLS::ExtensionType::EarlyData).should be_nil
    end
  end

  context "two ends held to the profile" do
    it "connect with TLS_AES_256_GCM_SHA384, ML-KEM-1024 and an ML-DSA-87 chain (§7, §8.4, §8.5)" do
      authority = post_quantum_authority
      TlsHarness.connect(profile_server(authority), profile_client(authority)) do |client_result, server_result|
        client, server = connected(client_result, server_result)
        client.cipher_suite.should eq(AES_256_GCM)
        client.group.should eq(MLKEM1024)
        server.group.should eq(MLKEM1024)
        TLS::Cnsa2Profile.chain_violation(client.peer_certificate_chain).should be_nil
        exchange_lines(client, server)
      end
    end

    it "resume a session established under the profile, with a fresh ML-KEM-1024 exchange (§10)" do
      authority = post_quantum_authority
      server_context = profile_server(authority)
      client_context = profile_client(authority)
      TlsHarness.connect(server_context, client_context) do |client_result, server_result|
        client, server = connected(client_result, server_result)
        exchange_lines(client, server)
      end
      TlsHarness.connect(server_context, client_context) do |client_result, server_result|
        client, server = connected(client_result, server_result)
        client.resumed?.should be_true
        server.resumed?.should be_true
        client.group.should eq(MLKEM1024)
        client.cipher_suite.should eq(AES_256_GCM)
      end
    end

    it "authenticate a client with an ML-DSA-87 chain when the server requires one (§8.3, §8.4)" do
      authority = post_quantum_authority
      server_context = profile_server(authority)
      server_context.client_verify_mode = TLS::ClientVerifyMode::Required
      server_context.client_trust_store = authority.trust_store
      # A ticket would carry the client's chain, about 15 KB, and the
      # harness's client is not reading while the server writes it.
      server_context.session_ticket_count = 0
      client_context = TLS::Context::Client.new
      client_context.trust_store = authority.trust_store
      client_context.certified_key = authority.issue_client(KeyKind::MlDsa87, common_name: "profile client")
      client_context.require_cnsa_2_profile
      TlsHarness.connect(server_context, client_context) do |client_result, server_result|
        _, server = connected(client_result, server_result)
        TLS::Cnsa2Profile.chain_violation(server.peer_certificate_chain).should be_nil
      end
    end
  end

  context "a server held to the profile" do
    it "selects TLS_AES_256_GCM_SHA384 when the client offers it after another suite (§7.1)" do
      authority = post_quantum_authority
      client_context = plain_client(authority, list_of_cipher_suites: [TLS::CipherSuite::TLS_AES_128_GCM_SHA256, AES_256_GCM])
      TlsHarness.connect(profile_server(authority), client_context) do |client_result, server_result|
        client, _ = connected(client_result, server_result)
        client.cipher_suite.should eq(AES_256_GCM)
      end
    end

    it "refuses a client that offers other suites alone (§7.1, handshake_failure)" do
      authority = post_quantum_authority
      client_context = plain_client(authority, list_of_cipher_suites: [TLS::CipherSuite::TLS_AES_128_GCM_SHA256, TLS::CipherSuite::TLS_CHACHA20_POLY1305_SHA256])
      TlsHarness.connect(profile_server(authority), client_context) do |client_result, server_result|
        alert_of(server_result).should eq(TLS::AlertDescription::HandshakeFailure)
        alert_of(client_result).should eq(TLS::AlertDescription::HandshakeFailure)
      end
    end

    it "selects ML-KEM-1024 when the client lists it after the hybrid, by HelloRetryRequest (§7.2.1)" do
      authority = post_quantum_authority
      client_context = plain_client(authority, list_of_groups: [TLS::NamedGroup::X25519MLKEM768, MLKEM1024])
      client_context.list_of_key_share_groups = [TLS::NamedGroup::X25519MLKEM768]
      TlsHarness.connect(profile_server(authority), client_context) do |client_result, server_result|
        client, _ = connected(client_result, server_result)
        client.group.should eq(MLKEM1024)
      end
    end

    it "refuses a client that offers other groups alone (§7.2.1, handshake_failure)" do
      authority = post_quantum_authority
      client_context = plain_client(authority, list_of_groups: [TLS::NamedGroup::X25519MLKEM768, TLS::NamedGroup::X25519])
      TlsHarness.connect(profile_server(authority), client_context) do |client_result, server_result|
        alert_of(server_result).should eq(TLS::AlertDescription::HandshakeFailure)
        alert_of(client_result).should eq(TLS::AlertDescription::HandshakeFailure)
      end
    end

    it "refuses a client whose signature_algorithms leaves mldsa87 out (§8.1, handshake_failure)" do
      authority = post_quantum_authority
      client_context = plain_client(authority, list_of_signature_schemes: [TLS::SignatureScheme::MlDsa65, TLS::SignatureScheme::EcdsaSecp256r1Sha256])
      TlsHarness.connect(profile_server(authority), client_context) do |client_result, server_result|
        alert_of(server_result).should eq(TLS::AlertDescription::HandshakeFailure)
        alert_of(client_result).should eq(TLS::AlertDescription::HandshakeFailure)
      end
    end

    it "refuses a default Beryl client (§5, handshake_failure)" do
      authority = post_quantum_authority
      client_context = TLS::Context::Client.new
      client_context.trust_store = authority.trust_store
      TlsHarness.connect(profile_server(authority), client_context) do |client_result, server_result|
        alert_of(server_result).should eq(TLS::AlertDescription::HandshakeFailure)
        alert_of(client_result).should eq(TLS::AlertDescription::HandshakeFailure)
      end
    end

    it "asks for mldsa87 alone in CertificateRequest and refuses a client that sends no certificate (§8.3, §8.4, certificate_required)" do
      authority = post_quantum_authority
      server_context = profile_server(authority)
      server_context.client_verify_mode = TLS::ClientVerifyMode::Required
      server_context.client_trust_store = authority.trust_store
      TlsHarness.connect(server_context, profile_client(authority)) do |_, server_result|
        alert_of(server_result).should eq(TLS::AlertDescription::CertificateRequired)
      end
    end

    it "refuses a client chain with an ML-DSA-87 leaf signed by a P-256 authority (§8.4, unsupported_certificate)" do
      authority = post_quantum_authority
      classical_authority = Authority.new("Beryl Test Root P-256")
      server_context = profile_server(authority)
      server_context.client_verify_mode = TLS::ClientVerifyMode::Required
      server_context.client_trust_store = classical_authority.trust_store
      server_context.session_ticket_count = 0
      client_context = plain_client(authority)
      client_context.certified_key = classical_authority.issue_client(KeyKind::MlDsa87)
      TlsHarness.connect(server_context, client_context) do |_, server_result|
        alert_of(server_result).should eq(TLS::AlertDescription::UnsupportedCertificate)
      end
    end

    it "does not resume a ticket sealed before the profile was required (§10)" do
      authority = post_quantum_authority
      server_context = plain_server(authority.issue(KeyKind::MlDsa87))
      client_context = plain_client(authority)
      TlsHarness.connect(server_context, client_context) do |client_result, server_result|
        client, server = connected(client_result, server_result)
        exchange_lines(client, server)
      end
      client_context.session_cache.size.should eq(1)
      server_context.require_cnsa_2_profile
      TlsHarness.connect(server_context, client_context) do |client_result, server_result|
        client, server = connected(client_result, server_result)
        client.resumed?.should be_false
        server.resumed?.should be_false
      end
    end
  end

  context "a client held to the profile" do
    it "is refused by a server whose key is not ML-DSA-87 (§8.5, handshake_failure)" do
      authority = Authority.new("Beryl Test Root ML-DSA-65", key_kind: KeyKind::MlDsa65)
      server_context = plain_server(authority.issue(KeyKind::MlDsa65))
      TlsHarness.connect(server_context, profile_client(authority)) do |client_result, server_result|
        alert_of(server_result).should eq(TLS::AlertDescription::HandshakeFailure)
        alert_of(client_result).should eq(TLS::AlertDescription::HandshakeFailure)
      end
    end

    it "refuses a server chain with an ML-DSA-87 leaf signed by a P-256 authority (§8.4, unsupported_certificate)" do
      classical_authority = Authority.new("Beryl Test Root P-256")
      server_context = plain_server(classical_authority.issue(KeyKind::MlDsa87))
      TlsHarness.connect(server_context, profile_client(classical_authority)) do |client_result, _|
        alert_of(client_result).should eq(TLS::AlertDescription::UnsupportedCertificate)
      end
    end

    it "refuses a server chain from an authority it does not trust (§8.4, unknown_ca)" do
      server_context = profile_server(post_quantum_authority)
      TlsHarness.connect(server_context, profile_client(post_quantum_authority)) do |client_result, _|
        alert_of(client_result).should eq(TLS::AlertDescription::UnknownCa)
      end
    end

    it "drops the sessions it cached before the profile was required, and does not offer one that was not established under it (§10)" do
      authority = post_quantum_authority
      server_context = plain_server(authority.issue(KeyKind::MlDsa87))
      client_context = plain_client(authority)
      TlsHarness.connect(server_context, client_context) do |client_result, server_result|
        client, server = connected(client_result, server_result)
        exchange_lines(client, server)
      end
      earlier_cache = client_context.session_cache
      earlier_cache.size.should eq(1)
      client_context.require_cnsa_2_profile
      client_context.session_cache.size.should eq(0)

      client_context.session_cache = earlier_cache
      TlsHarness.connect(server_context, client_context) do |client_result, server_result|
        client, _ = connected(client_result, server_result)
        client.resumed?.should be_false
      end
    end
  end

  context "a context whose settings were changed after the profile was required" do
    it "starts no client handshake, and says which setting breaks the profile (§5)" do
      authority = post_quantum_authority
      list_of_changes = {
        "cipher suites"     => ->(context : TLS::Context::Client) { context.list_of_cipher_suites = [AES_256_GCM, TLS::CipherSuite::TLS_AES_128_GCM_SHA256]; nil },
        "groups"            => ->(context : TLS::Context::Client) { context.list_of_groups = [MLKEM1024, TLS::NamedGroup::X25519MLKEM768]; nil },
        "key shares"        => ->(context : TLS::Context::Client) { context.list_of_key_share_groups = [] of TLS::NamedGroup; nil },
        "signature schemes" => ->(context : TLS::Context::Client) { context.list_of_signature_schemes = [MLDSA87, TLS::SignatureScheme::Ed25519]; nil },
        "does not verify"   => ->(context : TLS::Context::Client) { context.verify_mode = TLS::VerifyMode::None; nil },
        "GREASE"            => ->(context : TLS::Context::Client) { context.is_sending_grease = true; nil },
        "its own chain"     => ->(context : TLS::Context::Client) { context.certified_key = authority.issue_client(KeyKind::P256); nil },
      }
      list_of_changes.each do |expected_words, change|
        context = profile_client(authority)
        change.call(context)
        (context.cnsa_2_profile_violation || fail "no violation for #{expected_words}").should contain(expected_words)
        scripted = TlsHarness::ScriptedIO.new(Bytes.empty)
        error = expect_raises(TLS::Error, /requires the CNSA 2.0 profile/) do
          TLS::Socket::Client.new(scripted, context, hostname: "localhost")
        end
        (error.message || "").should contain(expected_words)
        # Nothing but the alert that closes the connection goes out.
        scripted.output.to_slice.should eq(Bytes[21, 3, 3, 0, 2, 2, TLS::AlertDescription::InternalError.value])
      end
    end

    it "starts no server handshake, and says which setting breaks the profile (§5)" do
      authority = post_quantum_authority
      list_of_changes = {
        "cipher suites"       => ->(context : TLS::Context::Server) { context.list_of_cipher_suites = [TLS::CipherSuite::TLS_CHACHA20_POLY1305_SHA256]; nil },
        "groups"              => ->(context : TLS::Context::Server) { context.list_of_groups = [MLKEM1024, TLS::NamedGroup::Secp256r1]; nil },
        "signature schemes"   => ->(context : TLS::Context::Server) { context.list_of_signature_schemes = [MLDSA87, TLS::SignatureScheme::MlDsa65]; nil },
        "without requiring"   => ->(context : TLS::Context::Server) { context.client_verify_mode = TLS::ClientVerifyMode::Optional; nil },
        "a chain it presents" => ->(context : TLS::Context::Server) { context.certified_key = authority.issue(KeyKind::MlDsa65); nil },
      }
      list_of_changes.each do |expected_words, change|
        context = profile_server(authority)
        change.call(context)
        (context.cnsa_2_profile_violation || fail "no violation for #{expected_words}").should contain(expected_words)
        TlsHarness.connect(context, profile_client(authority)) do |_, server_result|
          error = server_result.should be_a(TLS::Error)
          (error.message || "").should contain("requires the CNSA 2.0 profile")
          (error.message || "").should contain(expected_words)
        end
      end
    end

    it "refuses a chain per server name that is not an ML-DSA-87 chain (§8.4)" do
      authority = post_quantum_authority
      context = profile_server(authority)
      context.list_of_certified_keys_by_server_name = {"other.example" => Authority.new.issue(KeyKind::P256, list_of_dns_names: ["other.example"])}
      (context.cnsa_2_profile_violation || fail "no violation").should contain("a chain it presents")
    end
  end

  context "the chain rule" do
    it "accepts an ML-DSA-87 leaf under an ML-DSA-87 authority and names what breaks any other chain (§8.4, §8.5)" do
      authority = post_quantum_authority
      TLS::Cnsa2Profile.chain_violation(authority.issue(KeyKind::MlDsa87).list_of_certificates).should be_nil
      (TLS::Cnsa2Profile.chain_violation(authority.issue(KeyKind::MlDsa65).list_of_certificates) || "").should contain("leaf certificate's key")
      (TLS::Cnsa2Profile.chain_violation(authority.issue(KeyKind::P256).list_of_certificates) || "").should contain("leaf certificate's key")
      (TLS::Cnsa2Profile.chain_violation(Authority.new.issue(KeyKind::MlDsa87).list_of_certificates) || "").should contain("not signed with ML-DSA-87")
      (TLS::Cnsa2Profile.chain_violation([] of Beryl::Certificates::Certificate) || "").should contain("no certificate")
    end
  end
end
