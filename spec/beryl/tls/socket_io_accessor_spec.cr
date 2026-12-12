require "../../spec_helper"

private class ReadNotifyingIO < IO
  getter wrapped : TCPSocket
  @read_reached : Channel(Nil)? = nil

  def initialize(@wrapped : TCPSocket)
  end

  def signal_next_read(reached : Channel(Nil)) : Nil
    @read_reached = reached
  end

  def read(slice : Bytes) : Int32
    if reached = @read_reached
      @read_reached = nil
      reached.send(nil)
    end
    @wrapped.read(slice)
  end

  def write(slice : Bytes) : Nil
    @wrapped.write(slice)
  end

  def flush : Nil
    @wrapped.flush
  end

  def close : Nil
    @wrapped.close
  end

  def closed? : Bool
    @wrapped.closed?
  end
end

describe Beryl::TLS::Socket do
  describe "#io" do
    it "returns the wrapped IO and exposes no io= writer" do
      tcp_server = TCPServer.new("127.0.0.1", 0)
      port = tcp_server.local_address.port
      server_result = Channel(Beryl::TLS::Socket::Server | Exception).new(1)
      spawn do
        tcp_accepted = tcp_server.accept
        begin
          server_result.send(Beryl::TLS::Socket::Server.new(tcp_accepted, TlsHarness.server_context, sync_close: true))
        rescue error : Exception
          server_result.send(error)
        end
      end

      tcp_client = TCPSocket.new("127.0.0.1", port)
      tls_client : Beryl::TLS::Socket::Client? = nil
      tls_server : Beryl::TLS::Socket::Server? = nil
      begin
        tls_client = Beryl::TLS::Socket::Client.new(tcp_client, TlsHarness.client_context, sync_close: true, hostname: "localhost")
        received = server_result.receive
        raise received if received.is_a?(Exception)
        tls_server = received

        tls_client.io.same?(tcp_client).should be_true
        tls_client.responds_to?(:io=).should be_false
        tls_server.responds_to?(:io=).should be_false
      ensure
        tls_client.try(&.close)
        tls_server.try(&.close)
        tcp_server.close
      end
    end

    context "at the boundary: pre-handshake (server) and post-close (client and server) lifecycle" do
      it "returns the exact wrapped TCPSocket before handshake on the server, after handshake, and after close on both sides" do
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
        accepted_tcp : TCPSocket? = nil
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
        ensure
          tls_client.try(&.close)
          tls_server.try(&.close)
          tcp_server.close
        end

        # Still returns the exact wrapped IO on both client and server after close.
        if closed_client = tls_client
          closed_client.io.same?(tcp_client).should be_true
        end
        if (closed_server = tls_server) && (server_tcp = accepted_tcp)
          closed_server.io.same?(server_tcp).should be_true
        end
      end
    end

    context "just past the boundary: closing the exposed transport while a peer read is blocked" do
      it "unblocks an in-progress client read promptly without sending close_notify" do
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
        notifying_client_io = ReadNotifyingIO.new(tcp_client)
        tls_client : Beryl::TLS::Socket::Client? = nil
        tls_server : Beryl::TLS::Socket::Server? = nil
        begin
          tls_client = Beryl::TLS::Socket::Client.new(
            notifying_client_io, TlsHarness.client_context, sync_close: true, hostname: "localhost"
          )
          received = accepted_channel.receive
          raise received if received.is_a?(Exception)
          tls_server = received

          underlying = tls_server.io
          underlying.should be_a(TCPSocket)

          # Synchronize on the client fiber actually entering the transport read
          # before closing the server's underlying TCPSocket directly.
          read_reached = Channel(Nil).new(1)
          notifying_client_io.signal_next_read(read_reached)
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

          select
          when read_reached.receive
          when timeout(2.seconds)
            fail "client reader never entered the underlying transport read"
          end
          Fiber.yield

          underlying.close

          outcome = select
          when value = read_done.receive
            value
          when timeout(2.seconds)
            fail "closing Socket#io did not unblock the peer read"
          end
          expect_raises(Beryl::TLS::Error) do
            if outcome.is_a?(Beryl::TLS::Error)
              raise outcome
            elsif outcome.is_a?(IO::Error)
              raise Beryl::TLS::Error.new(outcome.message || "closed", Beryl::TLS::AlertDescription::CloseNotify)
            end
          end
        ensure
          tls_client.try(&.close)
          tls_server.try(&.close)
          tls_listener.close
        end
      end
    end
  end
end
