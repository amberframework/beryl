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

# A verifier written outside Beryl that says nothing about what it checks.
private class UndeclaredVerifier < TLS::CertificateVerifier
  def verify_chain(chain : Array(Beryl::Certificates::Certificate), hostname : String?) : Nil
  end
end

# A verifier written outside Beryl that validates through *inner* and
# declares that it does.
private class DeclaredVerifier < TLS::CertificateVerifier
  def initialize(@inner : TLS::CertificateVerifier)
  end

  def verify_chain(chain : Array(Beryl::Certificates::Certificate), hostname : String?) : Nil
    @inner.verify_chain(chain, hostname)
  end

  def validates_chain_to_trust_anchor? : Bool
    true
  end
end

# `WebPkiVerifier`'s checks (`ChainVerification` to *trust_store*, the
# name, the digitalSignature key usage, `CertificateVerifier.alert_for`) on
# a monotonic clock that does not move. Path building's elapsed-time budget
# (`Limits#largest_elapsed_time`) then never runs out, so the outcome does
# not depend on how fast the run is (#268).
private class FrozenClockVerifier < TLS::CertificateVerifier
  @instant_source : Proc(Time::Instant)

  def initialize(@trust_store : Beryl::Certificates::TrustStore)
    frozen_instant = Time.instant
    @instant_source = -> : Time::Instant { frozen_instant }
  end

  def validates_chain_to_trust_anchor? : Bool
    true
  end

  def verify_chain(chain : Array(Beryl::Certificates::Certificate), hostname : String?) : Nil
    leaf = chain.first? || raise TLS::CertificateRejected.new("the server sent no certificate", TLS::AlertDescription::DecodeError)
    identity = hostname.try { |name| Beryl::Certificates::ServiceIdentity.new(name) }
    Beryl::Certificates::ChainVerification.new(@trust_store, instant_source: @instant_source).verify(
      leaf, chain[1..],
      identity: identity,
      time: Time.utc,
      required_key_usage: Beryl::Certificates::KeyUsage::DigitalSignature,
    )
  rescue failure : Beryl::Certificates::VerificationFailed
    raise TLS::CertificateRejected.new("the certificate chain did not verify: #{failure.message}", TLS::CertificateVerifier.alert_for(failure))
  end
end

# A misbehaving server's key: it signs CertificateVerify with *scheme*
# whatever the client offered.
private class SchemeForcingKey < TLS::CertifiedKey
  def initialize(list_of_certificates : Array(Beryl::Certificates::Certificate), private_key : Beryl::Certificates::SigningKey,
                 @forced_scheme : TLS::SignatureScheme)
    super(list_of_certificates, private_key)
  end

  def signature_scheme_for(list_of_offered_values : Array(UInt16)) : TLS::SignatureScheme?
    @forced_scheme
  end
end

# The alert a profile client raises for a scripted ServerHello (or, with
# the HelloRetryRequest random, a HelloRetryRequest) that selects
# *cipher_suite* and carries *key_share*.
private def alert_for_scripted_server_hello(random : Bytes, cipher_suite : TLS::CipherSuite, key_share : Bytes) : TLS::AlertDescription
  server_hello = Messages::ServerHello.new(random, Bytes.empty, cipher_suite.value, [
    Messages::Extension.new(TLS::ExtensionType::KeyShare.value, key_share),
    Messages::Extension.new(TLS::ExtensionType::SupportedVersions.value, ExtensionCodec.encode_selected_version(TLS::ProtocolVersion::TLS_1_3)),
  ]).encode
  record = Bytes[22, 3, 3, (server_hello.size >> 8).to_u8, (server_hello.size & 0xFF).to_u8] + server_hello
  client_context = profile_client(post_quantum_authority)
  client_context.is_middlebox_compatible = false
  error = expect_raises(TLS::Error) do
    TLS::Socket::Client.new(TlsHarness::ScriptedIO.new(record), client_context, hostname: "localhost")
  end
  error.alert_description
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
      TlsHarness.connect(server_context, plain_client(authority)) do |_, server_result|
        alert_of(server_result).should eq(TLS::AlertDescription::CertificateRequired)
      end
    end

    it "accepts a client with an ML-DSA-87 chain, and both ends report that the connection met the profile (§8.4)" do
      authority = post_quantum_authority
      server_context = profile_server(authority)
      server_context.client_verify_mode = TLS::ClientVerifyMode::Required
      server_context.client_trust_store = authority.trust_store
      server_context.session_ticket_count = 0
      client_context = profile_client(authority)
      client_context.certified_key = authority.issue_client(KeyKind::MlDsa87)
      TlsHarness.connect(server_context, client_context) do |client_result, server_result|
        client, server = connected(client_result, server_result)
        client.meets_cnsa_2_profile?.should be_true
        server.meets_cnsa_2_profile?.should be_true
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

    it "refuses a server chain from an authority it does not trust, one that shares the trusted root's name (§8.4, unknown_ca)" do
      # Two roots of one name and two keys: path building checks the leaf
      # against the trusted root (wrong key) and goes on through the
      # server's root, so it checks ML-DSA-87 signatures before it reaches
      # NoTrustedPath. The verifier's clock stands still, so the 50 ms
      # path-building budget cannot end it first with BudgetExceeded
      # (BadCertificate) on a slow run (#268).
      server_context = profile_server(post_quantum_authority)
      client_context = profile_client(post_quantum_authority)
      client_context.certificate_verifier = FrozenClockVerifier.new(client_context.trust_store)
      TlsHarness.connect(server_context, client_context) do |client_result, _|
        alert_of(client_result).should eq(TLS::AlertDescription::UnknownCa)
      end
    end

    it "ends the handshake itself when the server asks for a certificate and it has none (§8.4, handshake_failure)" do
      authority = post_quantum_authority
      server_context = profile_server(authority)
      server_context.client_verify_mode = TLS::ClientVerifyMode::Required
      server_context.client_trust_store = authority.trust_store
      TlsHarness.connect(server_context, profile_client(authority)) do |client_result, server_result|
        error = client_result.should be_a(TLS::Error)
        (error.message || "").should contain("asks for a certificate this client cannot present")
        error.alert_description.should eq(TLS::AlertDescription::HandshakeFailure)
        alert_of(server_result).should eq(TLS::AlertDescription::HandshakeFailure)
      end
    end

    it "drops the sessions it cached before the profile was required, and does not offer one whose handshake used another group (§10)" do
      authority = post_quantum_authority
      server_context = plain_server(authority.issue(KeyKind::MlDsa87))
      server_context.list_of_groups = [TLS::NamedGroup::X25519, MLKEM1024]
      client_context = plain_client(authority, list_of_groups: [TLS::NamedGroup::X25519])
      TlsHarness.connect(server_context, client_context) do |client_result, server_result|
        client, server = connected(client_result, server_result)
        client.meets_cnsa_2_profile?.should be_false
        (client.cnsa_2_profile_violation || "").should contain("key exchange group")
        exchange_lines(client, server)
      end
      earlier_cache = client_context.session_cache
      earlier_cache.size.should eq(1)
      client_context.require_cnsa_2_profile
      client_context.session_cache.size.should eq(0)

      # Put back by hand, the earlier session is still passed over: the
      # server would resume it, and the client does not offer it.
      client_context.session_cache = earlier_cache
      TlsHarness.connect(server_context, client_context) do |client_result, server_result|
        client, server = connected(client_result, server_result)
        client.resumed?.should be_false
        server.resumed?.should be_false
        client.meets_cnsa_2_profile?.should be_true
      end
    end

    it "resumes a session whose own handshake met the profile, with a fresh ML-KEM-1024 exchange, and reports so (§9, §10)" do
      authority = post_quantum_authority
      server_context = profile_server(authority)
      client_context = profile_client(authority)
      TlsHarness.connect(server_context, client_context) do |client_result, server_result|
        client, server = connected(client_result, server_result)
        client.resumed?.should be_false
        client.meets_cnsa_2_profile?.should be_true
        client.cnsa_2_profile_violation.should be_nil
        server.meets_cnsa_2_profile?.should be_true
        exchange_lines(client, server)
      end
      TlsHarness.connect(server_context, client_context) do |client_result, server_result|
        client, server = connected(client_result, server_result)
        client.resumed?.should be_true
        server.resumed?.should be_true
        client.group.should eq(MLKEM1024)
        client.meets_cnsa_2_profile?.should be_true
        server.meets_cnsa_2_profile?.should be_true
      end
    end

    it "refuses a CertificateVerify signed with mldsa65 that a server sends unasked (§8.5, illegal_parameter)" do
      authority = post_quantum_authority
      server_context = plain_server(SchemeForcingKey.new(authority.issue(KeyKind::MlDsa87).list_of_certificates,
        authority.issue(KeyKind::MlDsa65).private_key, TLS::SignatureScheme::MlDsa65))
      TlsHarness.connect(server_context, profile_client(authority)) do |client_result, _|
        alert_of(client_result).should eq(TLS::AlertDescription::IllegalParameter)
      end
    end

    it "refuses a HelloRetryRequest that names another group (§7.2, illegal_parameter)" do
      {TLS::NamedGroup::X25519MLKEM768, TLS::NamedGroup::X25519, TLS::NamedGroup::Secp256r1}.each do |group|
        alert_for_scripted_server_hello(Messages::HELLO_RETRY_REQUEST_RANDOM, AES_256_GCM,
          ExtensionCodec.encode_selected_group(group.value)).should eq(TLS::AlertDescription::IllegalParameter)
      end
    end

    it "refuses a ServerHello that selects another suite or another group (§7.1, §7.2, illegal_parameter)" do
      share = ExtensionCodec.encode_server_key_share(ExtensionCodec::KeyShareEntry.new(MLKEM1024.value, Bytes.new(1568, 7_u8)))
      alert_for_scripted_server_hello(Random::Secure.random_bytes(32), TLS::CipherSuite::TLS_AES_128_GCM_SHA256, share).should eq(TLS::AlertDescription::IllegalParameter)
      alert_for_scripted_server_hello(Random::Secure.random_bytes(32), TLS::CipherSuite::TLS_CHACHA20_POLY1305_SHA256, share).should eq(TLS::AlertDescription::IllegalParameter)
      other_share = ExtensionCodec.encode_server_key_share(ExtensionCodec::KeyShareEntry.new(TLS::NamedGroup::X25519.value, Bytes.new(32, 9_u8)))
      alert_for_scripted_server_hello(Random::Secure.random_bytes(32), AES_256_GCM, other_share).should eq(TLS::AlertDescription::IllegalParameter)
    end
  end

  context "a session ticket" do
    it "is not resumed by a profile server given the ticket key afterwards, when its session used another group (§10)" do
      authority = post_quantum_authority
      certified_key = authority.issue(KeyKind::MlDsa87)
      shared_ticket_key = Random::Secure.random_bytes(32)
      earlier_server = plain_server(certified_key)
      earlier_server.list_of_groups = [TLS::NamedGroup::X25519]
      earlier_server.ticket_key = shared_ticket_key
      client_context = plain_client(authority, list_of_groups: [TLS::NamedGroup::X25519])
      TlsHarness.connect(earlier_server, client_context) do |client_result, server_result|
        client, server = connected(client_result, server_result)
        server.meets_cnsa_2_profile?.should be_false
        exchange_lines(client, server)
      end
      client_context.session_cache.size.should eq(1)

      server_context = TLS::Context::Server.new
      server_context.require_cnsa_2_profile
      server_context.ticket_key = shared_ticket_key
      server_context.certified_key = certified_key
      client_context.list_of_groups = [MLKEM1024]
      client_context.list_of_key_share_groups = [MLKEM1024]
      TlsHarness.connect(server_context, client_context) do |client_result, server_result|
        client, server = connected(client_result, server_result)
        client.resumed?.should be_false
        server.resumed?.should be_false
        server.meets_cnsa_2_profile?.should be_true
      end
    end

    it "is not resumed when its session's chain was signed by a P-256 authority (§8.4, §10)" do
      classical_authority = Authority.new("Beryl Test Root P-256")
      shared_ticket_key = Random::Secure.random_bytes(32)
      earlier_server = plain_server(classical_authority.issue(KeyKind::MlDsa87))
      earlier_server.ticket_key = shared_ticket_key
      client_context = plain_client(classical_authority)
      TlsHarness.connect(earlier_server, client_context) do |client_result, server_result|
        client, server = connected(client_result, server_result)
        (server.cnsa_2_profile_violation || "").should contain("not signed with ML-DSA-87")
        exchange_lines(client, server)
      end

      authority = post_quantum_authority
      server_context = profile_server(authority)
      server_context.ticket_key = shared_ticket_key
      client_context.trust_store = authority.trust_store
      TlsHarness.connect(server_context, client_context) do |client_result, server_result|
        client, server = connected(client_result, server_result)
        client.resumed?.should be_false
        server.resumed?.should be_false
      end
    end

    it "is resumed by a profile server given the ticket key afterwards, when its session met the profile by what it negotiated (§10)" do
      authority = post_quantum_authority
      certified_key = authority.issue(KeyKind::MlDsa87)
      shared_ticket_key = Random::Secure.random_bytes(32)
      earlier_server = plain_server(certified_key)
      earlier_server.ticket_key = shared_ticket_key
      client_context = plain_client(authority)
      TlsHarness.connect(earlier_server, client_context) do |client_result, server_result|
        client, server = connected(client_result, server_result)
        server.meets_cnsa_2_profile?.should be_true
        exchange_lines(client, server)
      end

      server_context = TLS::Context::Server.new
      server_context.certified_key = certified_key
      server_context.require_cnsa_2_profile
      server_context.ticket_key = shared_ticket_key
      TlsHarness.connect(server_context, client_context) do |client_result, server_result|
        client, server = connected(client_result, server_result)
        client.resumed?.should be_true
        server.resumed?.should be_true
        server.group.should eq(MLKEM1024)
        server.meets_cnsa_2_profile?.should be_true
      end
    end

    it "carries whether its session met the profile inside the sealed state, so changing it takes the ticket key" do
      ticket_key = Random::Secure.random_bytes(32)
      {true, false}.each do |is_met|
        state = TLS::SealedSessionState.new(AES_256_GCM, Bytes.new(48, 9), Time.utc.to_unix_ms, 7_200_u32, 0_u32, nil, "localhost",
          [] of Bytes, is_met)
        sealed = state.seal(ticket_key)
        opened = TLS::SealedSessionState.open(sealed, ticket_key) || fail "the ticket did not open"
        opened.established_under_cnsa_2_profile?.should eq(is_met)
        sealed.size.times do |index|
          altered = sealed.dup
          altered[index] ^= 1_u8
          TLS::SealedSessionState.open(altered, ticket_key).should be_nil
        end
      end
    end

    it "is not resumed on the client's word: a cached session that claims the profile over a ticket sealed without it gets a full handshake (§10)" do
      authority = post_quantum_authority
      server_context = profile_server(authority)
      client_context = profile_client(authority)
      pre_shared_key = Bytes.new(48, 9)
      state = TLS::SealedSessionState.new(AES_256_GCM, pre_shared_key, Time.utc.to_unix_ms, 7_200_u32, 0_u32, nil, "localhost")
      state.established_under_cnsa_2_profile?.should be_false
      client_context.session_cache.store(TLS::SessionTicket.new("localhost", AES_256_GCM, pre_shared_key, state.seal(server_context.ticket_key),
        0_u32, Time.instant, 2.hours, nil, client_context.certificate_verifier, true))
      TlsHarness.connect(server_context, client_context) do |client_result, server_result|
        client, server = connected(client_result, server_result)
        client.resumed?.should be_false
        server.resumed?.should be_false
      end

      # The same ticket with the record set is resumed, so the refusal
      # above is the record's doing.
      met_state = TLS::SealedSessionState.new(AES_256_GCM, pre_shared_key, Time.utc.to_unix_ms, 7_200_u32, 0_u32, nil, "localhost", [] of Bytes, true)
      client_context.session_cache.store(TLS::SessionTicket.new("localhost", AES_256_GCM, pre_shared_key, met_state.seal(server_context.ticket_key),
        0_u32, Time.instant, 2.hours, nil, client_context.certificate_verifier, true))
      TlsHarness.connect(server_context, client_context) do |client_result, server_result|
        client, server = connected(client_result, server_result)
        client.resumed?.should be_true
        server.resumed?.should be_true
      end
    end
  end

  context "the certificate verifier" do
    it "is refused at the switch when a client's is one that accepts any chain (§8.4)" do
      context = TLS::Context::Client.new
      context.certificate_verifier = TLS::InsecureVerifier.new
      error = expect_raises(TLS::Error, /cannot be applied to this context/) { context.require_cnsa_2_profile }
      (error.message || "").should contain("does not validate a chain to a trust anchor")
      # The switch stays on, so the context makes no connection either.
      context.requires_cnsa_2_profile?.should be_true
      expect_raises(TLS::Error, /requires the CNSA 2.0 profile/) do
        TLS::Socket::Client.new(TlsHarness::ScriptedIO.new(Bytes.empty), context, hostname: "localhost")
      end
    end

    it "is refused when a connection starts, when a client's was replaced after the switch (§8.4)" do
      authority = post_quantum_authority
      {TLS::InsecureVerifier.new, UndeclaredVerifier.new}.each do |verifier|
        context = profile_client(authority)
        context.certificate_verifier = verifier
        (context.cnsa_2_profile_violation || fail "no violation").should contain("does not validate a chain to a trust anchor")
        scripted = TlsHarness::ScriptedIO.new(Bytes.empty)
        expect_raises(TLS::Error, /requires the CNSA 2.0 profile.*certificate verifier/) do
          TLS::Socket::Client.new(scripted, context, hostname: "localhost")
        end
        scripted.output.to_slice.should eq(Bytes[21, 3, 3, 0, 2, 2, TLS::AlertDescription::InternalError.value])
      end
    end

    it "does not let a profile client accept a server chain from an authority it does not trust through a replaced verifier (§8.4)" do
      server_context = profile_server(post_quantum_authority)
      client_context = profile_client(post_quantum_authority)
      client_context.certificate_verifier = TLS::InsecureVerifier.new
      TlsHarness.connect(server_context, client_context) do |client_result, _|
        error = client_result.should be_a(TLS::Error)
        (error.message || "").should contain("requires the CNSA 2.0 profile")
      end
    end

    it "is refused at the switch and when a connection starts, when a server's client verifier accepts any chain (§8.4)" do
      authority = post_quantum_authority
      context = TLS::Context::Server.new
      context.certified_key = authority.issue(KeyKind::MlDsa87)
      context.client_verify_mode = TLS::ClientVerifyMode::Required
      context.client_certificate_verifier = TLS::InsecureVerifier.new
      error = expect_raises(TLS::Error, /cannot be applied to this context/) { context.require_cnsa_2_profile }
      (error.message || "").should contain("does not validate a chain to a trust anchor")

      {TLS::InsecureVerifier.new, UndeclaredVerifier.new}.each do |verifier|
        server_context = profile_server(authority)
        server_context.client_verify_mode = TLS::ClientVerifyMode::Required
        server_context.client_trust_store = authority.trust_store
        server_context.client_certificate_verifier = verifier
        client_context = profile_client(authority)
        client_context.certified_key = Authority.new("A Stranger", key_kind: KeyKind::MlDsa87).issue_client(KeyKind::MlDsa87)
        TlsHarness.connect(server_context, client_context) do |_, server_result|
          error = server_result.should be_a(TLS::Error)
          (error.message || "").should contain("requires the CNSA 2.0 profile")
          (error.message || "").should contain("client certificate verifier")
        end
      end
    end

    it "is accepted when it declares that it validates chains to a trust anchor (§8.4)" do
      authority = post_quantum_authority
      client_context = profile_client(authority)
      client_context.certificate_verifier = DeclaredVerifier.new(TLS::WebPkiVerifier.new(authority.trust_store))
      client_context.cnsa_2_profile_violation.should be_nil
      TlsHarness.connect(profile_server(authority), client_context) do |client_result, server_result|
        client, _ = connected(client_result, server_result)
        client.meets_cnsa_2_profile?.should be_true
      end
      TLS::WebPkiVerifier.new(authority.trust_store).validates_chain_to_trust_anchor?.should be_true
      TLS::ClientCertificateVerifier.new(authority.trust_store).validates_chain_to_trust_anchor?.should be_true
      TLS::InsecureVerifier.new.validates_chain_to_trust_anchor?.should be_false
      UndeclaredVerifier.new.validates_chain_to_trust_anchor?.should be_false
    end
  end

  context "the order of the configuration calls" do
    it "does not matter to a server: the switch first or last gives the same handshake (§5)" do
      authority = post_quantum_authority
      switch_first = TLS::Context::Server.new
      switch_first.require_cnsa_2_profile
      switch_first.certified_key = authority.issue(KeyKind::MlDsa87)
      switch_first.client_verify_mode = TLS::ClientVerifyMode::Required
      switch_first.client_trust_store = authority.trust_store
      switch_first.session_ticket_count = 0
      switch_last = TLS::Context::Server.new
      switch_last.certified_key = authority.issue(KeyKind::MlDsa87)
      switch_last.client_verify_mode = TLS::ClientVerifyMode::Required
      switch_last.client_trust_store = authority.trust_store
      switch_last.session_ticket_count = 0
      switch_last.require_cnsa_2_profile
      {switch_first, switch_last}.each do |server_context|
        server_context.cnsa_2_profile_violation.should be_nil
        client_context = profile_client(authority)
        client_context.certified_key = authority.issue_client(KeyKind::MlDsa87)
        TlsHarness.connect(server_context, client_context) do |client_result, server_result|
          _, server = connected(client_result, server_result)
          server.meets_cnsa_2_profile?.should be_true
        end
      end
    end

    it "does not matter to a refusal: a P-256 chain is refused at the switch when set before it and at connection start when set after (§8.4)" do
      classical_key = Authority.new.issue(KeyKind::P256)
      set_before = TLS::Context::Server.new
      set_before.certified_key = classical_key
      expect_raises(TLS::Error, /cannot be applied to this context: in a chain it presents/) { set_before.require_cnsa_2_profile }
      set_after = TLS::Context::Server.new
      set_after.require_cnsa_2_profile
      set_after.certified_key = classical_key
      {set_before, set_after}.each do |server_context|
        TlsHarness.connect(server_context, profile_client(post_quantum_authority)) do |_, server_result|
          error = server_result.should be_a(TLS::Error)
          (error.message || "").should contain("requires the CNSA 2.0 profile, and in a chain it presents")
        end
      end
    end

    it "does not matter to a client: the switch before or after the trust store and the client chain (§5)" do
      authority = post_quantum_authority
      switch_first = TLS::Context::Client.new
      switch_first.require_cnsa_2_profile
      switch_first.trust_store = authority.trust_store
      switch_first.certified_key = authority.issue_client(KeyKind::MlDsa87)
      switch_last = TLS::Context::Client.new
      switch_last.trust_store = authority.trust_store
      switch_last.certified_key = authority.issue_client(KeyKind::MlDsa87)
      switch_last.require_cnsa_2_profile
      {switch_first, switch_last}.each do |client_context|
        TlsHarness.connect(profile_server(authority), client_context) do |client_result, server_result|
          client, _ = connected(client_result, server_result)
          client.meets_cnsa_2_profile?.should be_true
        end
      end
    end
  end

  context "every setting of a context" do
    it "has a decision in the client table: a setting added without one fails here" do
      TLS::Context::Client.new.list_of_setting_names.sort.should eq(TLS::Cnsa2Profile::CLIENT_SETTING_DECISIONS.keys.sort)
    end

    it "has a decision in the server table: a setting added without one fails here" do
      TLS::Context::Server.new.list_of_setting_names.sort.should eq(TLS::Cnsa2Profile::SERVER_SETTING_DECISIONS.keys.sort)
    end

    it "is decided as set, checked or free, with a reason" do
      {TLS::Cnsa2Profile::CLIENT_SETTING_DECISIONS, TLS::Cnsa2Profile::SERVER_SETTING_DECISIONS}.each do |decisions|
        decisions.each do |setting_name, decision|
          decision.should match(/\A(set|checked|free): \S/), "#{setting_name}: #{decision}"
        end
      end
    end
  end

  context "a connection outside the profile" do
    it "reports which rule it missed, from what was negotiated" do
      TlsHarness.connect(TlsHarness.server_context, TlsHarness.client_context) do |client_result, server_result|
        client, server = connected(client_result, server_result)
        client.meets_cnsa_2_profile?.should be_false
        server.meets_cnsa_2_profile?.should be_false
        (client.cnsa_2_profile_violation || "").should contain("cipher suite")
      end
    end

    it "meets the profile by negotiation alone when both ends happen to use its values, without the switch" do
      authority = post_quantum_authority
      TlsHarness.connect(plain_server(authority.issue(KeyKind::MlDsa87)), plain_client(authority)) do |client_result, server_result|
        client, server = connected(client_result, server_result)
        client.meets_cnsa_2_profile?.should be_true
        server.meets_cnsa_2_profile?.should be_true
      end
    end

    it "misses the profile for an ML-DSA-65 leaf and for an ML-DSA-87 leaf under a P-256 authority" do
      smaller_authority = Authority.new("Beryl Test Root ML-DSA-65", key_kind: KeyKind::MlDsa65)
      client_context = plain_client(smaller_authority, list_of_signature_schemes: [TLS::SignatureScheme::MlDsa65])
      TlsHarness.connect(plain_server(smaller_authority.issue(KeyKind::MlDsa65)), client_context) do |client_result, server_result|
        client, _ = connected(client_result, server_result)
        (client.cnsa_2_profile_violation || "").should contain("CertificateVerify was signed with")
      end
      classical_authority = Authority.new("Beryl Test Root P-256")
      TlsHarness.connect(plain_server(classical_authority.issue(KeyKind::MlDsa87)), plain_client(classical_authority)) do |client_result, server_result|
        client, _ = connected(client_result, server_result)
        (client.cnsa_2_profile_violation || "").should contain("not signed with ML-DSA-87")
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
