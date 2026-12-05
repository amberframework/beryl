require "../../spec_helper"

private alias TLS = Beryl::TLS
private alias KeyKind = TestCertificateAuthority::KeyKind

private def expect_connected(client, server) : {TLS::Socket::Client, TLS::Socket::Server}
  raise client if client.is_a?(Exception)
  raise server if server.is_a?(Exception)
  {client, server}
end

private def leaf_data(certified_key : TLS::CertifiedKey) : Bytes
  certified_key.list_of_certificates.first.encoded
end

# A server that presents a P-256 certificate for a.example and an Ed25519
# one for b.example, and a third certificate (for localhost) when no name
# is listed.
private class TwoNameServer
  getter key_for_a : TLS::CertifiedKey = TlsHarness.authority.issue(KeyKind::P256, list_of_dns_names: ["a.example"], list_of_ip_addresses: [] of Bytes)
  getter key_for_b : TLS::CertifiedKey = TlsHarness.authority.issue(KeyKind::Ed25519, list_of_dns_names: ["b.example"], list_of_ip_addresses: [] of Bytes)
  getter default_key : TLS::CertifiedKey = TlsHarness.authority.issue(KeyKind::P256)
  getter context = TLS::Context::Server.new

  def initialize
    @context.certified_key = @default_key
    @context.list_of_certified_keys_by_server_name = {"a.example" => @key_for_a, "b.example" => @key_for_b}
  end
end

describe "Beryl::TLS server certificate chosen by server_name" do
  describe TLS::Context::Server do
    it "lists no certificate by server name, and refuses unrecognized names, by default" do
      context = TLS::Context::Server.new
      context.list_of_certified_keys_by_server_name.should be_empty
      context.refuses_unrecognized_server_names?.should be_true
    end

    it "presents its single certificate for any name, or none, while no name is listed" do
      server = TwoNameServer.new
      context = server.context
      context.list_of_certified_keys_by_server_name = {} of String => TLS::CertifiedKey
      context.certified_key_for_server_name("a.example").should be(server.default_key)
      context.certified_key_for_server_name("unlisted.example").should be(server.default_key)
      context.certified_key_for_server_name(nil).should be(server.default_key)
    end

    it "matches a name in uppercase or with a trailing dot to its lowercase entry" do
      server = TwoNameServer.new
      server.context.certified_key_for_server_name("a.example").should be(server.key_for_a)
      server.context.certified_key_for_server_name("A.Example").should be(server.key_for_a)
      server.context.certified_key_for_server_name("b.example.").should be(server.key_for_b)
      server.context.certified_key_for_server_name("B.EXAMPLE.").should be(server.key_for_b)
    end

    it "matches names exactly, with no wildcard expansion" do
      server = TwoNameServer.new
      server.context.list_of_certified_keys_by_server_name = {"*.example" => server.key_for_a}
      error = expect_raises(TLS::Error) { server.context.certified_key_for_server_name("c.example") }
      error.alert_description.should eq(TLS::AlertDescription::UnrecognizedName)
    end

    it "raises unrecognized_name for an unlisted name or no name when refusing" do
      server = TwoNameServer.new
      expect_raises(TLS::Error) { server.context.certified_key_for_server_name("c.example") }
        .alert_description.should eq(TLS::AlertDescription::UnrecognizedName)
      expect_raises(TLS::Error) { server.context.certified_key_for_server_name(nil) }
        .alert_description.should eq(TLS::AlertDescription::UnrecognizedName)
    end

    it "returns the single certificate for an unlisted name or no name when not refusing" do
      server = TwoNameServer.new
      server.context.refuses_unrecognized_server_names = false
      server.context.certified_key_for_server_name("c.example").should be(server.default_key)
      server.context.certified_key_for_server_name(nil).should be(server.default_key)
    end
  end

  describe "a handshake" do
    it "presents each listed name its own chain, signed by that chain's key" do
      server = TwoNameServer.new
      {"a.example" => server.key_for_a, "b.example" => server.key_for_b}.each do |hostname, expected_key|
        TlsHarness.connect(server.context, TlsHarness.client_context, hostname: hostname) do |client_result, server_result|
          client, tls_server = expect_connected(client_result, server_result)
          client.peer_certificate_chain.map(&.encoded).should eq(expected_key.list_of_certificates.map(&.encoded))
          tls_server.hostname.should eq(hostname)
        end
      end
    end

    it "chooses the CertificateVerify scheme from the chosen name's key" do
      server = TwoNameServer.new
      client_context = TlsHarness.client_context
      client_context.list_of_signature_schemes = [TLS::SignatureScheme::Ed25519]
      TlsHarness.connect(server.context, client_context, hostname: "b.example") do |client_result, server_result|
        client, _ = expect_connected(client_result, server_result)
        client.peer_certificate.try(&.encoded).should eq(leaf_data(server.key_for_b))
      end
      TlsHarness.connect(server.context, client_context, hostname: "a.example") do |client_result, server_result|
        server_result.as(TLS::Error).alert_description.should eq(TLS::AlertDescription::HandshakeFailure)
        client_result.as(TLS::PeerAlert).alert_description.should eq(TLS::AlertDescription::HandshakeFailure)
      end
    end

    it "presents the listed chain to a client that sends the name in uppercase" do
      server = TwoNameServer.new
      TlsHarness.connect(server.context, TlsHarness.client_context, hostname: "B.EXAMPLE") do |client_result, server_result|
        client, _ = expect_connected(client_result, server_result)
        client.peer_certificate.try(&.encoded).should eq(leaf_data(server.key_for_b))
      end
    end

    it "presents the listed chain after a HelloRetryRequest" do
      server = TwoNameServer.new
      server.context.list_of_groups = [TLS::NamedGroup::Secp256r1]
      TlsHarness.connect(server.context, TlsHarness.client_context, hostname: "b.example") do |client_result, server_result|
        client, _ = expect_connected(client_result, server_result)
        client.group.should eq(TLS::NamedGroup::Secp256r1)
        client.peer_certificate.try(&.encoded).should eq(leaf_data(server.key_for_b))
      end
    end

    it "refuses an unlisted name with unrecognized_name when refusing" do
      server = TwoNameServer.new
      TlsHarness.connect(server.context, TlsHarness.client_context, hostname: "localhost") do |client_result, server_result|
        server_result.as(TLS::Error).alert_description.should eq(TLS::AlertDescription::UnrecognizedName)
        client_result.as(TLS::PeerAlert).alert_description.should eq(TLS::AlertDescription::UnrecognizedName)
      end
    end

    it "refuses a client that names no server with unrecognized_name when refusing" do
      server = TwoNameServer.new
      # A client connecting by address sends no server_name (RFC 6066 §3).
      TlsHarness.connect(server.context, TlsHarness.client_context, hostname: "127.0.0.1") do |client_result, server_result|
        server_result.as(TLS::Error).alert_description.should eq(TLS::AlertDescription::UnrecognizedName)
        client_result.as(TLS::PeerAlert).alert_description.should eq(TLS::AlertDescription::UnrecognizedName)
      end
    end

    it "presents the single certificate to an unlisted name, and to no name, when not refusing" do
      server = TwoNameServer.new
      server.context.refuses_unrecognized_server_names = false
      {"localhost", "127.0.0.1"}.each do |hostname|
        TlsHarness.connect(server.context, TlsHarness.client_context, hostname: hostname) do |client_result, server_result|
          client, _ = expect_connected(client_result, server_result)
          client.peer_certificate.try(&.encoded).should eq(leaf_data(server.default_key))
        end
      end
    end

    it "never resumes a ticket issued for one listed name under another" do
      server = TwoNameServer.new
      client_context = TlsHarness.client_context
      TlsHarness.connect(server.context, client_context, hostname: "a.example") do |client_result, server_result|
        client, tls_server = expect_connected(client_result, server_result)
        client.print "ping\n"
        client.flush
        tls_server.gets.should eq("ping")
        tls_server.print "pong\n"
        tls_server.flush
        client.gets.should eq("pong")
      end
      ticket_for_a = client_context.session_cache.take("a.example") || raise "no ticket was issued for a.example"
      # The ticket for a.example, offered when connecting to b.example. Each
      # offer gets its own copy of the pre-shared key, which an offer wipes.
      client_context.session_cache.store(ticket_for_a.copy_with(server_name: "b.example",
        resumption_pre_shared_key: ticket_for_a.resumption_pre_shared_key.dup))

      TlsHarness.connect(server.context, client_context, hostname: "b.example") do |client_result, server_result|
        client, tls_server = expect_connected(client_result, server_result)
        client.resumed?.should be_false
        tls_server.resumed?.should be_false
        client.peer_certificate.try(&.encoded).should eq(leaf_data(server.key_for_b))
      end

      # The same ticket still resumes under the name it was issued for.
      client_context.session_cache.store(ticket_for_a)
      TlsHarness.connect(server.context, client_context, hostname: "a.example") do |client_result, server_result|
        client, _ = expect_connected(client_result, server_result)
        client.resumed?.should be_true
      end
    end
  end
end
