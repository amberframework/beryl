require "../../spec_helper"

private alias TLS = Beryl::TLS

# Calls a block before every write, at the moment the record layer hands
# over the records it gathered, and counts the writes and flushes.
private class ObservedIO < IO
  property before_write : Proc(Nil)? = nil
  getter write_count = 0
  getter flush_count = 0

  def initialize(@io : IO)
  end

  def read(slice : Bytes) : Int32
    @io.read(slice)
  end

  def write(slice : Bytes) : Nil
    @write_count += 1
    @before_write.try(&.call)
    @io.write(slice)
  end

  def flush : Nil
    @flush_count += 1
    @io.flush
  end
end

describe Beryl::TLS::Socket do
  describe "#flush" do
    {"flush"            => ->(socket : TLS::Socket::Server) { socket.flush; nil },
     "unbuffered_flush" => ->(socket : TLS::Socket::Server) { socket.unbuffered_flush }}.each do |name, flush|
      it "leaves the records a handshake gathered to the handshake (#{name})" do
        client_io, server_io = UNIXSocket.pair
        observed_io = ObservedIO.new(server_io)
        server = TLS::Socket::Server.new(observed_io, TlsHarness.server_context, accept: false)
        record_layer = server.@record_layer
        # What a handshake on another fiber has gathered and not yet sent.
        record_layer.write_change_cipher_spec
        gathered_bytesize = record_layer.gathered_bytesize
        flush.call(server)
        record_layer.gathered_bytesize.should eq(gathered_bytesize)
        observed_io.write_count.should eq(0)
        observed_io.flush_count.should eq(0)
      ensure
        client_io.try(&.close)
        server_io.try(&.close)
      end
    end

    it "lets a handshake finish while another fiber flushes at each of its writes, and flushes after it" do
      client_io, server_io = UNIXSocket.pair
      observed_io = ObservedIO.new(server_io)
      server = TLS::Socket::Server.new(observed_io, TlsHarness.server_context, accept: false)
      observed_io.before_write = -> do
        flushed = Channel(Nil).new(1)
        spawn do
          server.flush
        ensure
          flushed.send(nil)
        end
        select
        when flushed.receive
        when timeout(5.seconds)
          fail "the other fiber's flush did not return within five seconds"
        end
      end
      received = Channel(String | Exception).new(1)
      spawn do
        client = TLS::Socket::Client.new(client_io, TlsHarness.client_context, hostname: "localhost")
        received.send(client.read_string(5))
      rescue error
        received.send(error)
      end
      server.accept
      observed_io.before_write = nil
      flush_count = observed_io.flush_count
      server.print "hello"
      server.flush
      observed_io.flush_count.should eq(flush_count + 1)
      received.receive.should eq("hello")
    ensure
      client_io.try(&.close)
      server_io.try(&.close)
    end
  end
end
