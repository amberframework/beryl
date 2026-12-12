require "../../spec_helper"

private class UndeclaredWebPkiSubclass < Beryl::TLS::WebPkiVerifier
  def verify_chain(chain : Array(Beryl::Certificates::Certificate), hostname : String?) : Nil
    # Intentionally skips chain verification without declaring trust-anchor validation.
  end
end

private class DeclaredWebPkiSubclass < Beryl::TLS::WebPkiVerifier
  def validates_chain_to_trust_anchor? : Bool
    true
  end
end

private class UndeclaredClientVerifierSubclass < Beryl::TLS::ClientCertificateVerifier
  def verify_chain(chain : Array(Beryl::Certificates::Certificate), hostname : String?) : Nil
    # Intentionally skips chain verification without declaring trust-anchor validation.
  end
end

private class DeclaredClientVerifierSubclass < Beryl::TLS::ClientCertificateVerifier
  def validates_chain_to_trust_anchor? : Bool
    true
  end
end

describe Beryl::TLS::WebPkiVerifier do
  describe "#validates_chain_to_trust_anchor?" do
    it "returns true for the exact built-in WebPkiVerifier class" do
      authority = TestCertificateAuthority::Authority.new("Beryl CNSA Root", key_kind: TestCertificateAuthority::KeyKind::MlDsa87)
      base_verifier = Beryl::TLS::WebPkiVerifier.new(authority.trust_store)
      base_verifier.validates_chain_to_trust_anchor?.should be_true
    end

    context "at the boundary, with an explicitly declared subclass" do
      it "returns true and completes a CNSA 2.0 server-authenticated handshake" do
        authority = TestCertificateAuthority::Authority.new("Beryl CNSA Root", key_kind: TestCertificateAuthority::KeyKind::MlDsa87)
        declared = DeclaredWebPkiSubclass.new(authority.trust_store)
        declared.validates_chain_to_trust_anchor?.should be_true

        server_context = Beryl::TLS::Context::Server.new
        server_context.certified_key = authority.issue(TestCertificateAuthority::KeyKind::MlDsa87)
        server_context.require_cnsa_2_profile

        declared_client = Beryl::TLS::Context::Client.new
        declared_client.certificate_verifier = declared
        declared_client.require_cnsa_2_profile
        declared_client.cnsa_2_profile_violation.should be_nil

        TlsHarness.connect(server_context, declared_client) do |client_result, server_result|
          client = client_result.should be_a(Beryl::TLS::Socket::Client)
          server = server_result.should be_a(Beryl::TLS::Socket::Server)
          client.meets_cnsa_2_profile?.should be_true
          server.meets_cnsa_2_profile?.should be_true
        end
      end
    end

    context "just past the boundary, with an undeclared subclass" do
      it "returns false and is refused when set before require_cnsa_2_profile" do
        authority = TestCertificateAuthority::Authority.new("Beryl CNSA Root", key_kind: TestCertificateAuthority::KeyKind::MlDsa87)
        undeclared = UndeclaredWebPkiSubclass.new(authority.trust_store)
        undeclared.validates_chain_to_trust_anchor?.should be_false

        client_context = Beryl::TLS::Context::Client.new
        client_context.certificate_verifier = undeclared
        expect_raises(
          Beryl::TLS::Error,
          "the CNSA 2.0 profile cannot be applied to this context: its certificate verifier (UndeclaredWebPkiSubclass) does not validate a chain to a trust anchor"
        ) do
          client_context.require_cnsa_2_profile
        end
      end

      it "reports a violation when replaced after require_cnsa_2_profile" do
        authority = TestCertificateAuthority::Authority.new("Beryl CNSA Root", key_kind: TestCertificateAuthority::KeyKind::MlDsa87)
        undeclared = UndeclaredWebPkiSubclass.new(authority.trust_store)

        post_context = Beryl::TLS::Context::Client.new
        post_context.trust_store = authority.trust_store
        post_context.require_cnsa_2_profile
        post_context.certificate_verifier = undeclared
        post_context.cnsa_2_profile_violation.should eq(
          "its certificate verifier (UndeclaredWebPkiSubclass) does not validate a chain to a trust anchor"
        )
      end
    end
  end
end

describe Beryl::TLS::ClientCertificateVerifier do
  describe "#validates_chain_to_trust_anchor?" do
    it "returns true for the exact built-in ClientCertificateVerifier class" do
      authority = TestCertificateAuthority::Authority.new("Beryl CNSA Client Root", key_kind: TestCertificateAuthority::KeyKind::MlDsa87)
      base_verifier = Beryl::TLS::ClientCertificateVerifier.new(authority.trust_store)
      base_verifier.validates_chain_to_trust_anchor?.should be_true
    end

    context "at the boundary, with an explicitly declared subclass" do
      it "returns true and completes a CNSA 2.0 mutually authenticated handshake" do
        authority = TestCertificateAuthority::Authority.new("Beryl CNSA Client Root", key_kind: TestCertificateAuthority::KeyKind::MlDsa87)
        declared = DeclaredClientVerifierSubclass.new(authority.trust_store)
        declared.validates_chain_to_trust_anchor?.should be_true

        declared_server = Beryl::TLS::Context::Server.new
        declared_server.certified_key = authority.issue(TestCertificateAuthority::KeyKind::MlDsa87)
        declared_server.client_verify_mode = Beryl::TLS::ClientVerifyMode::Required
        declared_server.client_certificate_verifier = declared
        # A ticket carrying an ML-DSA-87 client chain is ~15 KB and would fill the
        # socket-pair buffer while TlsHarness.connect waits for the server to return.
        declared_server.session_ticket_count = 0
        declared_server.require_cnsa_2_profile
        declared_server.cnsa_2_profile_violation.should be_nil

        client_context = Beryl::TLS::Context::Client.new
        client_context.trust_store = authority.trust_store
        client_context.certified_key = authority.issue_client(TestCertificateAuthority::KeyKind::MlDsa87, common_name: "client")
        client_context.require_cnsa_2_profile

        TlsHarness.connect(declared_server, client_context) do |client_result, server_result|
          client = client_result.should be_a(Beryl::TLS::Socket::Client)
          server = server_result.should be_a(Beryl::TLS::Socket::Server)
          client.meets_cnsa_2_profile?.should be_true
          server.meets_cnsa_2_profile?.should be_true
        end
      end
    end

    context "just past the boundary, with an undeclared subclass" do
      it "returns false and is refused when set before require_cnsa_2_profile" do
        authority = TestCertificateAuthority::Authority.new("Beryl CNSA Client Root", key_kind: TestCertificateAuthority::KeyKind::MlDsa87)
        undeclared = UndeclaredClientVerifierSubclass.new(authority.trust_store)
        undeclared.validates_chain_to_trust_anchor?.should be_false

        server_context = Beryl::TLS::Context::Server.new
        server_context.certified_key = authority.issue(TestCertificateAuthority::KeyKind::MlDsa87)
        server_context.client_verify_mode = Beryl::TLS::ClientVerifyMode::Required
        server_context.client_certificate_verifier = undeclared
        expect_raises(
          Beryl::TLS::Error,
          "the CNSA 2.0 profile cannot be applied to this context: its client certificate verifier (UndeclaredClientVerifierSubclass) does not validate a chain to a trust anchor"
        ) do
          server_context.require_cnsa_2_profile
        end
      end

      it "reports a violation when replaced after require_cnsa_2_profile" do
        authority = TestCertificateAuthority::Authority.new("Beryl CNSA Client Root", key_kind: TestCertificateAuthority::KeyKind::MlDsa87)
        undeclared = UndeclaredClientVerifierSubclass.new(authority.trust_store)

        post_server = Beryl::TLS::Context::Server.new
        post_server.certified_key = authority.issue(TestCertificateAuthority::KeyKind::MlDsa87)
        post_server.client_verify_mode = Beryl::TLS::ClientVerifyMode::Required
        post_server.client_trust_store = authority.trust_store
        post_server.require_cnsa_2_profile
        post_server.client_certificate_verifier = undeclared
        post_server.cnsa_2_profile_violation.should eq(
          "its client certificate verifier (UndeclaredClientVerifierSubclass) does not validate a chain to a trust anchor"
        )
      end
    end
  end
end
