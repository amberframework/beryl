require "../../spec_helper"

describe "Beryl::TLS::Socket#io (#62)" do
  it "returns the wrapped TCPSocket for both client and server sockets without blocking or writing" do
    tcp_server = TCPServer.new("127.0.0.1", 0)
    port = tcp_server.local_address.port
    server_result = Channel(Beryl::TLS::Socket::Server | Exception).new(1)
    server_tcp_channel = Channel(TCPSocket).new(1)

    spawn do
      tcp_accepted = tcp_server.accept
      server_tcp_channel.send(tcp_accepted)
      begin
        # accept: false lets us inspect #io before the handshake runs too.
        tls_server = Beryl::TLS::Socket::Server.new(
          tcp_accepted, TlsHarness.server_context, sync_close: true, accept: false
        )
        tls_server.io.should be_a(TCPSocket)
        tls_server.io.same?(tcp_accepted).should be_true
        tls_server.accept
        server_result.send(tls_server)
      rescue error : Exception
        server_result.send(error)
      end
    end

    tcp_client = TCPSocket.new("127.0.0.1", port)
    tls_client : Beryl::TLS::Socket::Client? = nil
    tls_server : Beryl::TLS::Socket::Server? = nil
    begin
      tls_client = Beryl::TLS::Socket::Client.new(
        tcp_client, TlsHarness.client_context, sync_close: true, hostname: "localhost"
      )
      received = server_result.receive
      raise received if received.is_a?(Exception)
      tls_server = received
      accepted_tcp = server_tcp_channel.receive

      tls_client.io.should be_a(TCPSocket)
      tls_client.io.same?(tcp_client).should be_true
      tls_server.io.should be_a(TCPSocket)
      tls_server.io.same?(accepted_tcp).should be_true

      # Accessor is read-only.
      tls_client.responds_to?(:io=).should be_false
      tls_server.responds_to?(:io=).should be_false
    ensure
      tls_client.try(&.close)
      tls_server.try(&.close)
      tcp_server.close
    end

    # Still returns the same underlying IO after close.
    if closed_client = tls_client
      closed_client.io.same?(tcp_client).should be_true
    end
  end

  it "exposes the accepted TCPSocket from Beryl::TLS::Server so a caller can shut it down directly" do
    tcp_server = TCPServer.new("127.0.0.1", 0)
    port = tcp_server.local_address.port
    tls_listener = Beryl::TLS::Server.new(tcp_server, TlsHarness.server_context)
    accepted_channel = Channel(Beryl::TLS::Socket::Server | Exception).new(1)

    spawn do
      begin
        accepted = tls_listener.accept
        accepted.accept
        accepted_channel.send(accepted)
      rescue error : Exception
        accepted_channel.send(error)
      end
    end

    tcp_client = TCPSocket.new("127.0.0.1", port)
    tls_client : Beryl::TLS::Socket::Client? = nil
    tls_server : Beryl::TLS::Socket::Server? = nil
    begin
      tls_client = Beryl::TLS::Socket::Client.new(
        tcp_client, TlsHarness.client_context, sync_close: true, hostname: "localhost"
      )
      received = accepted_channel.receive
      raise received if received.is_a?(Exception)
      tls_server = received

      underlying = tls_server.io
      underlying.should be_a(TCPSocket)

      # Closing the underlying TCPSocket directly ends a blocked client read
      # promptly without sending close_notify.
      client = tls_client
      read_done = Channel(Int32 | Exception).new(1)
      spawn do
        begin
          buffer = Bytes.new(16)
          read_done.send(client.read(buffer))
        rescue error : Exception
          read_done.send(error)
        end
      end

      underlying.close

      outcome = select
      when value = read_done.receive
        value
      when timeout(2.seconds)
        fail "closing Socket#io did not unblock the peer read"
      end
      outcome.should be_a(Beryl::TLS::Error | IO::Error)
    ensure
      tls_client.try(&.close)
      tls_server.try(&.close)
      tls_listener.close
    end
  end
end
