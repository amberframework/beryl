require "../../spec_helper"

private alias TLS = Beryl::TLS
private alias V1 = Beryl::Crypto::V1
private alias KeyKind = TestCertificateAuthority::KeyKind
private alias Messages = Beryl::TLS::Messages
private alias ExtensionCodec = Beryl::TLS::Messages::ExtensionCodec

# ML-DSA in TLS 1.3 (draft-ietf-tls-mldsa): the signature schemes mldsa44
# (0x0904), mldsa65 (0x0905) and mldsa87 (0x0906) in CertificateVerify,
# under certificates whose keys and signatures are ML-DSA (RFC 9881).

private LIST_OF_PARAMETER_SETS = [
  {KeyKind::MlDsa44, TLS::SignatureScheme::MlDsa44},
  {KeyKind::MlDsa65, TLS::SignatureScheme::MlDsa65},
  {KeyKind::MlDsa87, TLS::SignatureScheme::MlDsa87},
]

# A server context whose leaf and authority both hold keys of *key_kind*,
# and that authority.
private def post_quantum_server(key_kind : KeyKind) : {TLS::Context::Server, TestCertificateAuthority::Authority}
  authority = TestCertificateAuthority::Authority.new("Beryl Test Root #{key_kind}", key_kind: key_kind)
  context = TLS::Context::Server.new
  context.certified_key = authority.issue(key_kind)
  {context, authority}
end

# A client context that trusts *authority* and accepts *list_of_schemes*
# alone in CertificateVerify.
private def client_accepting(authority : TestCertificateAuthority::Authority, list_of_schemes : Array(TLS::SignatureScheme)) : TLS::Context::Client
  context = TLS::Context::Client.new
  context.trust_store = authority.trust_store
  context.list_of_signature_schemes = list_of_schemes
  context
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

private def alert_of(error : TLS::Socket::Client | TLS::Socket::Server | Exception) : TLS::AlertDescription
  (error.should be_a(TLS::Error)).alert_description
end

describe "Beryl::TLS ML-DSA" do
  context "the signature schemes" do
    it "carries the code points of draft-ietf-tls-mldsa" do
      TLS::SignatureScheme::MlDsa44.value.should eq(0x0904)
      TLS::SignatureScheme::MlDsa65.value.should eq(0x0905)
      TLS::SignatureScheme::MlDsa87.value.should eq(0x0906)
      TLS::SignatureScheme::MlDsa87.ml_dsa?.should be_true
      TLS::SignatureScheme::Ed25519.ml_dsa?.should be_false
    end

    it "leaves ML-DSA out of the default lists of a client and of a server" do
      TLS::Context::Client.new.list_of_signature_schemes.any?(&.ml_dsa?).should be_false
      TLS::Context::Server.new.list_of_signature_schemes.any?(&.ml_dsa?).should be_false
      hello = first_client_hello(TlsHarness.client_context)
      list_of_schemes = ExtensionCodec.decode_u16_list(hello.extension(TLS::ExtensionType::SignatureAlgorithms) || fail "no signature_algorithms")
      ({0x0904_u16, 0x0905_u16, 0x0906_u16}.to_a & list_of_schemes).should be_empty
    end

    it "offers mldsa87 first in signature_algorithms and signature_algorithms_cert when a client lists it first" do
      client_context = TlsHarness.client_context
      client_context.is_sending_grease = false
      client_context.list_of_signature_schemes = [TLS::SignatureScheme::MlDsa87, TLS::SignatureScheme::EcdsaSecp256r1Sha256]
      hello = first_client_hello(client_context)
      ExtensionCodec.decode_u16_list(hello.extension(TLS::ExtensionType::SignatureAlgorithms) || fail "no signature_algorithms").should eq([0x0906_u16, 0x0403_u16])
      ExtensionCodec.decode_u16_list(hello.extension(TLS::ExtensionType::SignatureAlgorithmsCert) || fail "no signature_algorithms_cert").first.should eq(0x0906_u16)
    end
  end

  context "a certified key" do
    LIST_OF_PARAMETER_SETS.each do |key_kind, scheme|
      it "signs #{scheme} with a #{key_kind} key, over the content as it stands and an empty context string" do
        certified_key = TestCertificateAuthority::Authority.new.issue(key_kind)
        certified_key.list_of_signature_schemes.should eq([scheme])
        certified_key.signature_scheme_for([0x0403_u16, scheme.value]).should eq(scheme)
        certified_key.signature_scheme_for([0x0403_u16, 0x0807_u16]).should be_nil

        content = Random::Secure.random_bytes(130)
        signature = certified_key.sign(scheme, content, TLS::HandshakeRandomness.new)
        leaf = certified_key.list_of_certificates.first
        key = leaf.subject_public_key_info.verification_key || fail "the leaf key was not read"
        TLS::CertificateVerifier.scheme_fits_key?(leaf, scheme).should be_true
        TLS::CertificateVerifier.verify_with_key(key, scheme, content, signature).should be_true

        altered_signature = signature.dup
        altered_signature[10] ^= 1_u8
        TLS::CertificateVerifier.verify_with_key(key, scheme, content, altered_signature).should be_false
        TLS::CertificateVerifier.verify_with_key(key, scheme, content[0, 129], signature).should be_false
        TLS::CertificateVerifier.verify_with_key(key, scheme, content, Bytes.empty).should be_false
      end
    end

    it "verifies CertificateVerify in pure ML-DSA with an empty context string alone, and no signature of another length" do
      content = Random::Secure.random_bytes(130)
      {% for set in [44, 65, 87] %}
        begin
          signing_key = V1::MLDSA{{ set }}::SigningKey.generate
          key = signing_key.verification_key
          scheme = TLS::SignatureScheme::MlDsa{{ set }}
          TLS::CertificateVerifier.verify_with_key(key, scheme, content, signing_key.sign(content)).should be_true
          # A context string, as an application protocol of its own would
          # use, makes another signature (draft-ietf-tls-mldsa: the context
          # is empty).
          TLS::CertificateVerifier.verify_with_key(key, scheme, content, signing_key.sign(content, "TLS 1.3, server CertificateVerify".to_slice)).should be_false
          size = V1::MLDSA{{ set }}::SIGNATURE_SIZE
          signature = signing_key.sign(content)
          {0, 1, size - 1, size + 1, 2420, 3309, 4627, 2 * size}.each do |bytesize|
            next if bytesize == size
            candidate = Bytes.new(bytesize)
            signature[0, {bytesize, size}.min].copy_to(candidate)
            TLS::CertificateVerifier.verify_with_key(key, scheme, content, candidate).should be_false
          end
        end
      {% end %}
    end

    it "does not verify one parameter set's scheme under another's key, nor a classical scheme under an ML-DSA key" do
      certified_key = TestCertificateAuthority::Authority.new.issue(KeyKind::MlDsa87)
      content = Random::Secure.random_bytes(130)
      signature = certified_key.sign(TLS::SignatureScheme::MlDsa87, content, TLS::HandshakeRandomness.new)
      leaf = certified_key.list_of_certificates.first
      key = leaf.subject_public_key_info.verification_key || fail "the leaf key was not read"
      {TLS::SignatureScheme::MlDsa44, TLS::SignatureScheme::MlDsa65, TLS::SignatureScheme::Ed25519, TLS::SignatureScheme::EcdsaSecp256r1Sha256}.each do |other_scheme|
        TLS::CertificateVerifier.scheme_fits_key?(leaf, other_scheme).should be_false
        TLS::CertificateVerifier.verify_with_key(key, other_scheme, content, signature).should be_false
      end
      error = expect_raises(TLS::Error) { certified_key.sign(TLS::SignatureScheme::MlDsa65, content, TLS::HandshakeRandomness.new) }
      error.alert_description.should eq(TLS::AlertDescription::InternalError)
    end

    it "does not verify an ML-DSA scheme under a P-256, RSA or Ed25519 key" do
      content = Random::Secure.random_bytes(130)
      {KeyKind::P256, KeyKind::Rsa2048, KeyKind::Ed25519}.each do |key_kind|
        certified_key = TestCertificateAuthority::Authority.new.issue(key_kind)
        leaf = certified_key.list_of_certificates.first
        key = leaf.subject_public_key_info.verification_key || fail "the leaf key was not read"
        signature = certified_key.sign(certified_key.list_of_signature_schemes.first, content, TLS::HandshakeRandomness.new)
        LIST_OF_PARAMETER_SETS.each do |_, scheme|
          TLS::CertificateVerifier.scheme_fits_key?(leaf, scheme).should be_false
          TLS::CertificateVerifier.verify_with_key(key, scheme, content, signature).should be_false
          error = expect_raises(TLS::Error) { certified_key.sign(scheme, content, TLS::HandshakeRandomness.new) }
          error.alert_description.should eq(TLS::AlertDescription::InternalError)
        end
      end
    end

    it "signs with fresh randomness: two signatures of one content differ and both verify" do
      certified_key = TestCertificateAuthority::Authority.new.issue(KeyKind::MlDsa65)
      content = Random::Secure.random_bytes(130)
      first = certified_key.sign(TLS::SignatureScheme::MlDsa65, content, TLS::HandshakeRandomness.new)
      second = certified_key.sign(TLS::SignatureScheme::MlDsa65, content, TLS::HandshakeRandomness.new)
      first.should_not eq(second)
      key = certified_key.list_of_certificates.first.subject_public_key_info.verification_key || fail "the leaf key was not read"
      TLS::CertificateVerifier.verify_with_key(key, TLS::SignatureScheme::MlDsa65, content, first).should be_true
      TLS::CertificateVerifier.verify_with_key(key, TLS::SignatureScheme::MlDsa65, content, second).should be_true
    end
  end

  context "a handshake" do
    LIST_OF_PARAMETER_SETS.each do |key_kind, scheme|
      it "completes with a #{key_kind} leaf and authority when the client lists #{scheme} alone" do
        server_context, authority = post_quantum_server(key_kind)
        TlsHarness.connect(server_context, client_accepting(authority, [scheme])) do |client, server|
          client = client.should be_a(TLS::Socket::Client)
          server = server.should be_a(TLS::Socket::Server)
          client.print "ping\n"
          client.flush
          server.gets.should eq("ping")
          server.print "pong\n"
          server.flush
          client.gets.should eq("pong")
        end
      end
    end

    it "completes with ML-KEM-1024, AES-256-GCM and ML-DSA-87 together: every part post-quantum" do
      server_context, authority = post_quantum_server(KeyKind::MlDsa87)
      server_context.list_of_groups = [TLS::NamedGroup::MLKEM1024]
      server_context.list_of_cipher_suites = [TLS::CipherSuite::TLS_AES_256_GCM_SHA384]
      client_context = client_accepting(authority, [TLS::SignatureScheme::MlDsa87])
      client_context.list_of_groups = [TLS::NamedGroup::MLKEM1024]
      client_context.list_of_key_share_groups = [TLS::NamedGroup::MLKEM1024]
      client_context.list_of_cipher_suites = [TLS::CipherSuite::TLS_AES_256_GCM_SHA384]
      TlsHarness.connect(server_context, client_context) do |client, server|
        client = client.should be_a(TLS::Socket::Client)
        server.should be_a(TLS::Socket::Server)
        client.group.should eq(TLS::NamedGroup::MLKEM1024)
        client.cipher_suite.should eq(TLS::CipherSuite::TLS_AES_256_GCM_SHA384)
      end
    end

    it "fails with handshake_failure when the client's default list holds no scheme the server's ML-DSA key signs" do
      server_context, authority = post_quantum_server(KeyKind::MlDsa87)
      client_context = TLS::Context::Client.new
      client_context.trust_store = authority.trust_store
      TlsHarness.connect(server_context, client_context) do |client, server|
        alert_of(server).should eq(TLS::AlertDescription::HandshakeFailure)
        alert_of(client).should eq(TLS::AlertDescription::HandshakeFailure)
      end
    end

    it "fails with handshake_failure when the client lists mldsa65 and the server's key is ML-DSA-87" do
      server_context, authority = post_quantum_server(KeyKind::MlDsa87)
      TlsHarness.connect(server_context, client_accepting(authority, [TLS::SignatureScheme::MlDsa65])) do |client, server|
        alert_of(server).should eq(TLS::AlertDescription::HandshakeFailure)
        alert_of(client).should eq(TLS::AlertDescription::HandshakeFailure)
      end
    end

    it "is refused by the client when the server signs mldsa65 under an ML-DSA-87 leaf (decrypt_error: the key does not verify that scheme)" do
      authority = TestCertificateAuthority::Authority.new("Beryl Test Root ML-DSA-87", key_kind: KeyKind::MlDsa87)
      server_context = TLS::Context::Server.new
      server_context.certified_key = TLS::CertifiedKey.new(authority.issue(KeyKind::MlDsa87).list_of_certificates,
        authority.issue(KeyKind::MlDsa65).private_key)
      client_context = client_accepting(authority, [TLS::SignatureScheme::MlDsa65, TLS::SignatureScheme::MlDsa87])
      TlsHarness.connect(server_context, client_context) do |client, _|
        error = client.should be_a(TLS::Error)
        error.alert_description.should eq(TLS::AlertDescription::DecryptError)
      end
    end

    it "is refused by the client when the server signs mldsa87 under an ML-DSA-65 leaf (decrypt_error)" do
      authority = TestCertificateAuthority::Authority.new("Beryl Test Root ML-DSA-65", key_kind: KeyKind::MlDsa65)
      server_context = TLS::Context::Server.new
      server_context.certified_key = TLS::CertifiedKey.new(authority.issue(KeyKind::MlDsa65).list_of_certificates,
        authority.issue(KeyKind::MlDsa87).private_key)
      client_context = client_accepting(authority, [TLS::SignatureScheme::MlDsa65, TLS::SignatureScheme::MlDsa87])
      TlsHarness.connect(server_context, client_context) do |client, _|
        alert_of(client).should eq(TLS::AlertDescription::DecryptError)
      end
    end

    it "refuses an ML-DSA chain from an authority the client does not trust (unknown_ca)" do
      server_context, _ = post_quantum_server(KeyKind::MlDsa87)
      stranger = TestCertificateAuthority::Authority.new("Another Root", key_kind: KeyKind::MlDsa87)
      TlsHarness.connect(server_context, client_accepting(stranger, [TLS::SignatureScheme::MlDsa87])) do |client, _|
        alert_of(client).should eq(TLS::AlertDescription::UnknownCa)
      end
    end
  end

  context "a context's list of signature schemes" do
    it "is refused when empty, for a client and for a server" do
      expect_raises(ArgumentError, /at least one scheme/) { TLS::Context::Client.new.list_of_signature_schemes = [] of TLS::SignatureScheme }
      expect_raises(ArgumentError, /at least one scheme/) { TLS::Context::Server.new.list_of_signature_schemes = [] of TLS::SignatureScheme }
    end

    it "is refused when it names a scheme TLS 1.3 does not sign CertificateVerify with, and keeps the list it had" do
      {TLS::SignatureScheme::RsaPkcs1Sha256, TLS::SignatureScheme::RsaPkcs1Sha1, TLS::SignatureScheme::EcdsaSha1}.each do |scheme|
        client_context = TLS::Context::Client.new
        earlier_list = client_context.list_of_signature_schemes.dup
        expect_raises(ArgumentError, /not a scheme TLS 1.3 signs/) { client_context.list_of_signature_schemes = [TLS::SignatureScheme::MlDsa87, scheme] }
        client_context.list_of_signature_schemes.should eq(earlier_list)
        server_context = TLS::Context::Server.new
        expect_raises(ArgumentError, /not a scheme TLS 1.3 signs/) { server_context.list_of_signature_schemes = [scheme] }
        server_context.list_of_signature_schemes.should eq(TLS::CertificateVerifier::LIST_OF_VERIFIED_SIGNATURE_SCHEMES)
      end
    end

    it "accepts the three ML-DSA schemes and every scheme Beryl verifies, for a client and for a server" do
      list_of_schemes = LIST_OF_PARAMETER_SETS.map { |_, scheme| scheme } + TLS::CertificateVerifier::LIST_OF_VERIFIED_SIGNATURE_SCHEMES
      client_context = TLS::Context::Client.new
      client_context.list_of_signature_schemes = list_of_schemes
      client_context.list_of_signature_schemes.should eq(list_of_schemes)
      server_context = TLS::Context::Server.new
      server_context.list_of_signature_schemes = list_of_schemes
      server_context.list_of_signature_schemes.should eq(list_of_schemes)
    end
  end

  context "a client certificate" do
    it "is accepted with an ML-DSA-87 key when the server lists mldsa87, and the server sees the peer" do
      server_context, authority = post_quantum_server(KeyKind::MlDsa87)
      server_context.client_verify_mode = TLS::ClientVerifyMode::Required
      server_context.client_trust_store = authority.trust_store
      server_context.list_of_signature_schemes = [TLS::SignatureScheme::MlDsa87]
      # A session ticket carries the client's chain, here about 15 KB, and
      # the server writes its tickets before its constructor returns. This
      # harness reads nothing on the client side until then, and a socket
      # pair buffers less than that, so the server sends no tickets here.
      server_context.session_ticket_count = 0
      client_context = client_accepting(authority, [TLS::SignatureScheme::MlDsa87])
      client_context.certified_key = authority.issue_client(KeyKind::MlDsa87, common_name: "post-quantum client")
      TlsHarness.connect(server_context, client_context) do |client, server|
        client.should be_a(TLS::Socket::Client)
        server = server.should be_a(TLS::Socket::Server)
        peer = server.peer_certificate || fail "the server holds no peer certificate"
        peer.subject_public_key_info.verification_key.should be_a(V1::MLDSA87::VerificationKey)
      end
    end

    it "is refused by the server when the client signs mldsa65 under an ML-DSA-87 leaf (illegal_parameter)" do
      server_context, authority = post_quantum_server(KeyKind::MlDsa87)
      server_context.client_verify_mode = TLS::ClientVerifyMode::Required
      server_context.client_trust_store = authority.trust_store
      server_context.list_of_signature_schemes = [TLS::SignatureScheme::MlDsa65, TLS::SignatureScheme::MlDsa87]
      server_context.session_ticket_count = 0
      client_context = client_accepting(authority, [TLS::SignatureScheme::MlDsa87])
      client_context.certified_key = TLS::CertifiedKey.new(authority.issue_client(KeyKind::MlDsa87).list_of_certificates,
        authority.issue_client(KeyKind::MlDsa65).private_key)
      TlsHarness.connect(server_context, client_context) do |_, server|
        alert_of(server).should eq(TLS::AlertDescription::IllegalParameter)
      end
    end

    it "is not sent when the server's CertificateRequest leaves ML-DSA out, so a server that requires one refuses (certificate_required)" do
      server_context, authority = post_quantum_server(KeyKind::MlDsa87)
      server_context.client_verify_mode = TLS::ClientVerifyMode::Required
      server_context.client_trust_store = authority.trust_store
      client_context = client_accepting(authority, [TLS::SignatureScheme::MlDsa87])
      client_context.certified_key = authority.issue_client(KeyKind::MlDsa87)
      TlsHarness.connect(server_context, client_context) do |_, server|
        alert_of(server).should eq(TLS::AlertDescription::CertificateRequired)
      end
    end
  end
end
