require "../../spec_helper"

private alias TLS = Beryl::TLS

private def expect_connected(client, server) : {TLS::Socket::Client, TLS::Socket::Server}
  raise client if client.is_a?(Exception)
  raise server if server.is_a?(Exception)
  {client, server}
end

# Reads exactly *bytesize* bytes from *socket*.
private def read_exactly(socket : IO, bytesize : Int32) : String
  bytes = Bytes.new(bytesize)
  socket.read_fully(bytes)
  String.new(bytes)
end

# Runs the block in a fiber and fails when it does not return within one
# second, so a call that blocks shows up as a failure rather than a hang.
private def within_one_second(&block : -> Int32) : Int32
  result = Channel(Int32).new(1)
  spawn { result.send(block.call) }
  select
  when count = result.receive
    count
  when timeout(1.second)
    fail "the call blocked"
  end
end

describe "Beryl::TLS::Socket#count_of_unread_plaintext_bytes" do
  it "is 0 after a response read exactly to its end" do
    TlsHarness.connect(TlsHarness.server_context, TlsHarness.client_context) do |client_result, server_result|
      client, server = expect_connected(client_result, server_result)
      server.print "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
      server.flush
      read_exactly(client, 40).should eq("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
      client.count_of_unread_plaintext_bytes.should eq(0)
    end
  end

  it "counts the extra bytes the peer sent in the same record as the response" do
    TlsHarness.connect(TlsHarness.server_context, TlsHarness.client_context) do |client_result, server_result|
      client, server = expect_connected(client_result, server_result)
      server.print "okSTRAY!"
      server.flush
      read_exactly(client, 2).should eq("ok")
      client.count_of_unread_plaintext_bytes.should eq(6)
      read_exactly(client, 6).should eq("STRAY!")
      client.count_of_unread_plaintext_bytes.should eq(0)
    end
  end

  it "counts extra bytes from a second record once that record is decrypted, and never reads it from the IO itself" do
    TlsHarness.connect(TlsHarness.server_context, TlsHarness.client_context) do |client_result, server_result|
      client, server = expect_connected(client_result, server_result)
      server.print "ok"
      server.flush
      read_exactly(client, 2).should eq("ok")

      # A second record reaches the client's socket; asking does not read it.
      server.print "STRAY!"
      server.flush
      within_one_second { client.count_of_unread_plaintext_bytes }.should eq(0)

      client.peek.size.should eq(6)
      client.count_of_unread_plaintext_bytes.should eq(6)
    end
  end

  it "answers without blocking while the peer sends nothing" do
    TlsHarness.connect(TlsHarness.server_context, TlsHarness.client_context) do |client_result, server_result|
      client, server = expect_connected(client_result, server_result)
      within_one_second { client.count_of_unread_plaintext_bytes }.should eq(0)
      within_one_second { server.count_of_unread_plaintext_bytes }.should eq(0)
    end
  end
end
