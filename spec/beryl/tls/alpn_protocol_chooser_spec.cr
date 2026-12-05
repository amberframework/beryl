require "../../spec_helper"

private alias TLS = Beryl::TLS

private def expect_connected(client, server) : {TLS::Socket::Client, TLS::Socket::Server}
  raise client if client.is_a?(Exception)
  raise server if server.is_a?(Exception)
  {client, server}
end

private def client_context_offering_h2_and_http1 : TLS::Context::Client
  client_context = TlsHarness.client_context
  client_context.alpn_protocols = ["h2", "http/1.1"]
  client_context
end

describe "Beryl::TLS::Context::Server#alpn_protocol_chooser" do
  it "is unset by default, and the server then selects from list_of_alpn_protocols" do
    server_context = TlsHarness.server_context
    server_context.alpn_protocol_chooser.should be_nil
    server_context.alpn_protocols = ["h2", "http/1.1"]
    TlsHarness.connect(server_context, client_context_offering_h2_and_http1) do |client_result, server_result|
      client, server = expect_connected(client_result, server_result)
      client.alpn_protocol.should eq("h2")
      server.alpn_protocol.should eq("h2")
    end
  end

  it "selects from the protocols the chooser returns instead of list_of_alpn_protocols" do
    server_context = TlsHarness.server_context
    server_context.alpn_protocols = ["h2", "http/1.1"]
    server_context.alpn_protocol_chooser = -> { ["http/1.1"] }
    TlsHarness.connect(server_context, client_context_offering_h2_and_http1) do |client_result, server_result|
      client, server = expect_connected(client_result, server_result)
      client.alpn_protocol.should eq("http/1.1")
      server.alpn_protocol.should eq("http/1.1")
    end
  end

  it "refuses a client with no protocol in common with the chooser's list (no_application_protocol)" do
    server_context = TlsHarness.server_context
    server_context.alpn_protocols = ["h2", "http/1.1"]
    server_context.alpn_protocol_chooser = -> { ["spdy/3"] }
    TlsHarness.connect(server_context, client_context_offering_h2_and_http1) do |client_result, server_result|
      server_result.as(TLS::Error).alert_description.should eq(TLS::AlertDescription::NoApplicationProtocol)
      client_result.as(TLS::PeerAlert).alert_description.should eq(TLS::AlertDescription::NoApplicationProtocol)
    end
  end

  it "asks the chooser once per handshake, a handshake with a HelloRetryRequest included" do
    call_count = 0
    server_context = TlsHarness.server_context
    # The client sends no secp256r1 share, so the server asks for one.
    server_context.list_of_groups = [TLS::NamedGroup::Secp256r1]
    server_context.alpn_protocol_chooser = -> do
      call_count += 1
      ["http/1.1"]
    end
    TlsHarness.connect(server_context, client_context_offering_h2_and_http1) do |client_result, server_result|
      client, _ = expect_connected(client_result, server_result)
      client.group.should eq(TLS::NamedGroup::Secp256r1)
      client.alpn_protocol.should eq("http/1.1")
    end
    call_count.should eq(1)

    server_context.list_of_groups = [TLS::NamedGroup::X25519]
    TlsHarness.connect(server_context, client_context_offering_h2_and_http1) do |client_result, server_result|
      client, _ = expect_connected(client_result, server_result)
      client.alpn_protocol.should eq("http/1.1")
    end
    call_count.should eq(2)
  end
  it "ends the handshake with internal_error when the chooser raises, sending only the alert" do
    server_context = TlsHarness.server_context
    server_context.alpn_protocol_chooser = -> : Array(String) { raise "the connection counter is being reset" }
    client_output = TlsHarness::ScriptedIO.new(Bytes.empty)
    expect_raises(IO::EOFError) do
      TLS::Socket::Client.new(client_output, client_context_offering_h2_and_http1, hostname: "localhost")
    end
    server_io = TlsHarness::ScriptedIO.new(client_output.output.to_slice)
    error = expect_raises(TLS::Error, /the ALPN protocol chooser raised: the connection counter is being reset/) do
      TLS::Socket::Server.new(server_io, server_context)
    end
    error.alert_description.should eq(TLS::AlertDescription::InternalError)
    server_io.output.to_slice.should eq(Bytes[21, 3, 3, 0, 2, 2, 80])
  end
end
