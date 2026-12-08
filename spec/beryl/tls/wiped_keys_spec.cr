require "../../spec_helper"

private alias TLS = Beryl::TLS

# Wraps one end of the socket pair: it can refuse writes as a connection
# the peer reset does, hold the next write until the spec releases it, and
# signal when a fiber comes to read.
private class FailingIO < IO
  property? is_refusing_writes = false
  @held_write : {Channel(Nil), Channel(Nil)}? = nil
  @read_reached : Channel(Nil)? = nil

  def initialize(@io : IO)
  end

  # Holds the next write: *entered* is signaled once it waits inside the
  # write, and it goes on once *release* is.
  def hold_next_write(entered : Channel(Nil), release : Channel(Nil)) : Nil
    @held_write = {entered, release}
  end

  # Signals *reached* when a fiber comes to the next read.
  def signal_next_read(reached : Channel(Nil)) : Nil
    @read_reached = reached
  end

  def read(slice : Bytes) : Int32
    if read_reached = @read_reached
      @read_reached = nil
      read_reached.send(nil)
    end
    @io.read(slice)
  end

  def write(slice : Bytes) : Nil
    if held_write = @held_write
      @held_write = nil
      entered, release = held_write
      entered.send(nil)
      # Bounded, so a failing example cannot leave the write waiting.
      select
      when release.receive
      when timeout(5.seconds)
      end
    end
    raise IO::Error.new("the peer reset the connection") if is_refusing_writes?
    @io.write(slice)
  end

  def flush : Nil
    @io.flush
  end

  def close : Nil
    @io.close
  end
end

# Opens nothing: it closes its socket as another thread's close would, in
# the middle of opening a record, then reports a record as a half-wiped
# key could.
private class ProtectionWipedWhileOpening < TLS::RecordProtection
  def initialize(cipher_suite : TLS::CipherSuite, @socket : TLS::Socket, @content_type : TLS::ContentType, @content : Bytes)
    super(cipher_suite, Bytes.new(cipher_suite.hash_algorithm.bytesize))
  end

  def open(header : Bytes, ciphertext : Bytes, *, into plaintext_storage : Bytes) : {TLS::ContentType, Bytes}?
    @socket.close
    {@content_type, @content}
  end
end

# Connects a server over a `FailingIO` to a client and yields both. With
# *is_raising_io_errors* the server raises TLS failures as `IO::Error`, as
# the sockets a `TLS::Server` accepts do.
private def connect_with_failing_server(*, is_raising_io_errors : Bool = true, sync_close : Bool = true, &)
  client_io, server_io = UNIXSocket.pair
  failing_io = FailingIO.new(server_io)
  server_channel = Channel(TLS::Socket::Server | Exception).new(1)
  spawn do
    server_channel.send(TLS::Socket::Server.new(failing_io, TlsHarness.server_context, sync_close: sync_close))
  rescue error
    server_channel.send(error)
  end
  client = TLS::Socket::Client.new(client_io, TlsHarness.client_context, sync_close: true, hostname: "localhost")
  server = server_channel.receive
  raise server if server.is_a?(Exception)
  server.is_raising_io_errors = is_raising_io_errors
  begin
    yield server, client, failing_io
  ensure
    server_io.close
    client_io.close
  end
end

# Runs the block in a fiber of its own; the channel gets what it raised, or
# nil.
private def error_raised_in_fiber(name : String, &block : -> _) : Channel(Exception?)
  raised = Channel(Exception?).new(1)
  spawn(name: name) do
    block.call
    raised.send(nil)
  rescue error
    raised.send(error)
  end
  raised
end

# Waits for *channel*, failing the example instead of hanging when nothing
# arrives within five seconds.
private def receive_within_five_seconds(channel : Channel(T), what : String) : T forall T
  select
  when value = channel.receive
    value
  when timeout(5.seconds)
    fail "#{what} did not happen within five seconds"
  end
end

# A connection's keys are wiped when one fiber closes it or meets a
# failure, while another fiber may be reading or waiting to write. That
# other fiber sees the connection's end, never `Crypto::KeyWiped`.
describe Beryl::TLS::Socket do
  describe "#read" do
    it "ends with an IO::Error when another fiber's write failed and the peer's last bytes arrive after it" do
      connect_with_failing_server do |server, client, failing_io|
        reading = Channel(Nil).new(1)
        failing_io.signal_next_read(reading)
        read_error = error_raised_in_fiber("wiped keys spec reader") { server.read(Bytes.new(16)) }
        receive_within_five_seconds(reading, "the read reaching the IO")

        failing_io.is_refusing_writes = true
        server.print "lost"
        expect_raises(IO::Error, "the peer reset the connection") { server.flush }
        server.@are_secrets_wiped.should be_true

        client.print "last words"
        client.flush
        error = receive_within_five_seconds(read_error, "the end of the read")
        error.should be_a(TLS::ConnectionFailed)
        error.try(&.message).should eq("the connection failed earlier")
      end
    end

    it "raises ConnectionClosed there when TLS failures are not raised as IO errors" do
      connect_with_failing_server(is_raising_io_errors: false) do |server, client, failing_io|
        reading = Channel(Nil).new(1)
        failing_io.signal_next_read(reading)
        read_error = error_raised_in_fiber("wiped keys spec reader") { server.peek }
        receive_within_five_seconds(reading, "the read reaching the IO")

        failing_io.is_refusing_writes = true
        server.print "lost"
        expect_raises(IO::Error, "the peer reset the connection") { server.flush }

        client.print "last words"
        client.flush
        receive_within_five_seconds(read_error, "the end of the read").should be_a(TLS::ConnectionClosed)
      end
    end

    it "ends with Closed stream when another fiber closed the socket and bytes arrive after it" do
      # The IO stays open, so the blocked read gets the client's bytes.
      connect_with_failing_server(sync_close: false) do |server, client, failing_io|
        reading = Channel(Nil).new(1)
        failing_io.signal_next_read(reading)
        read_error = error_raised_in_fiber("wiped keys spec reader") { server.read(Bytes.new(16)) }
        receive_within_five_seconds(reading, "the read reaching the IO")

        server.close
        client.print "too late"
        client.flush
        error = receive_within_five_seconds(read_error, "the end of the read")
        error.should be_a(IO::Error)
        error.try(&.message).should eq("Closed stream")
      end
    end

    it "still raises the TLS error of a malformed record that arrives once the keys are wiped" do
      connect_with_failing_server(is_raising_io_errors: false) do |server, client, failing_io|
        reading = Channel(Nil).new(1)
        failing_io.signal_next_read(reading)
        read_error = error_raised_in_fiber("wiped keys spec reader") { server.read(Bytes.new(16)) }
        receive_within_five_seconds(reading, "the read reaching the IO")

        failing_io.is_refusing_writes = true
        server.print "lost"
        expect_raises(IO::Error, "the peer reset the connection") { server.flush }

        # No alert can be sealed for it: the write key is gone.
        client.@io.write(Bytes[0x63, 0x03, 0x03, 0x00, 0x01, 0x00])
        error = receive_within_five_seconds(read_error, "the end of the read")
        error.should be_a(TLS::Error)
        error.try(&.message).should eq("a record of type 99")
      end
    end

    it "hands out nothing from a record whose key was wiped while it was being opened" do
      {TLS::ContentType::ApplicationData => "garbage".to_slice,
       TLS::ContentType::Alert           => Bytes[1, 0]}.each do |content_type, content|
        connect_with_failing_server do |server, client, _failing_io|
          server.@record_layer.read_protection = ProtectionWipedWhileOpening.new(server.cipher_suite, server, content_type, content)
          client.print "a record"
          client.flush
          expect_raises(IO::Error, "Closed stream") { server.read(Bytes.new(16)) }
        end
      end
    end

    it "still raises KeyWiped when a key was wiped on a connection that neither closed nor failed" do
      connect_with_failing_server do |server, client, _failing_io|
        protection = server.@record_layer.read_protection || fail "the server has no read protection"
        protection.wipe
        client.print "a record"
        client.flush
        expect_raises(Beryl::Crypto::KeyWiped) { server.read(Bytes.new(16)) }
      end
    end
  end

  describe "#write" do
    it "ends with an IO::Error when it waited on the write lock while another fiber's write failed" do
      connect_with_failing_server do |server, _client, failing_io|
        server.sync = true
        entered = Channel(Nil).new(1)
        release = Channel(Nil).new(1)
        failing_io.hold_next_write(entered, release)
        first_error = error_raised_in_fiber("wiped keys spec first writer") { server.write("first".to_slice) }
        receive_within_five_seconds(entered, "the first write reaching the IO")
        # The fibers of this example share one thread and the send does not
        # yield, so this example goes on only once the second writer passed
        # its checks and waits on the lock.
        writing = Channel(Nil).new(1)
        second_error = error_raised_in_fiber("wiped keys spec second writer") do
          writing.send(nil)
          server.write("second".to_slice)
        end
        receive_within_five_seconds(writing, "the second write")
        failing_io.is_refusing_writes = true
        release.send(nil)
        receive_within_five_seconds(first_error, "the first write").try(&.message).should eq("the peer reset the connection")
        error = receive_within_five_seconds(second_error, "the second write")
        error.should be_a(TLS::ConnectionFailed)
        error.try(&.message).should eq("the connection failed earlier")
      end
    end
  end
end
