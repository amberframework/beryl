require "../../spec_helper"

private alias TLS = Beryl::TLS

# Runs the block in a fiber that then waits on *client*'s write lock, held
# by this one until the second block returned; returns what it raised.
private def error_after_waiting_on_the_write_lock(client : TLS::Socket::Client, write : ->, & : ->) : Exception?
  finished = Channel(Exception?).new(1)
  started = Channel(Nil).new(1)
  client.@write_mutex.synchronize do
    spawn do
      started.send(nil)
      write.call
      finished.send(nil)
    rescue error
      finished.send(error)
    end
    # The fibers share one thread and the send does not yield, so the write
    # has reached the lock once this is received.
    started.receive
    yield
  end
  select
  when error = finished.receive
    error
  when timeout(5.seconds)
    fail "the write did not finish within five seconds"
  end
end

private def with_connection(&)
  TlsHarness.connect(TlsHarness.server_context, TlsHarness.client_context) do |client, server|
    raise client if client.is_a?(Exception)
    raise server if server.is_a?(Exception)
    yield client, server
  end
end

describe Beryl::TLS::Socket do
  describe "#write" do
    it "gathers a small write only under the write lock" do
      with_connection do |client, server|
        client.print "first "
        error = error_after_waiting_on_the_write_lock(client, -> { client.print "second\n" }) do
          client.@pending_plaintext_bytesize.should eq("first ".bytesize)
        end
        error.should be_nil
        client.flush
        server.gets.should eq("first second")
      end
    end

    it "refuses a small write that waited on the lock while the connection closed" do
      with_connection do |client, server|
        client.print "last\n"
        error = error_after_waiting_on_the_write_lock(client, -> { client.print "late\n" }) { client.close }
        error.should be_a(IO::Error)
        error.try(&.message).should eq("Closed stream")
        server.gets.should eq("last")
        server.gets.should be_nil
      end
    end

    it "refuses a small write that waited on the lock while close_write ended the sending side" do
      with_connection do |client, server|
        client.print "last\n"
        error = error_after_waiting_on_the_write_lock(client, -> { client.print "late\n" }) { client.close_write }
        error.should be_a(IO::Error)
        error.try(&.message).should eq("Closed stream (the write side was closed)")
        server.gets.should eq("last")
        server.gets.should be_nil
      end
    end
  end

  describe "#accept" do
    it "refuses a server closed before its handshake without reading or writing" do
      client_io, server_io = UNIXSocket.pair
      server = TLS::Socket::Server.new(server_io, TlsHarness.server_context, accept: false)
      server.close
      expect_raises(IO::Error, "Closed stream") { server.accept }
      client_io.read_timeout = 20.milliseconds
      expect_raises(IO::TimeoutError) { client_io.read_byte }
      server.@has_failed.should be_false
    ensure
      client_io.try(&.close)
      server_io.try(&.close)
    end
  end
end
