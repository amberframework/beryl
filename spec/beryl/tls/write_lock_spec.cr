require "../../spec_helper"

private alias TLS = Beryl::TLS

# A reentrant mutex that counts how often it is taken, nested takes
# included, as `Beryl::TLS::Socket` takes its write lock. It can also
# signal the next fiber that comes to take it.
private class CountingMutex < Mutex
  @take_count = Atomic(Int32).new(0)
  @next_lock_reached : Channel(Nil)? = nil

  def initialize
    super(:reentrant)
  end

  def take_count : Int32
    @take_count.get
  end

  def reset_take_count : Nil
    @take_count.set(0)
  end

  # Signals *reached* once the next fiber comes to take the lock, before
  # it waits on it.
  def signal_next_lock(reached : Channel(Nil)) : Nil
    @next_lock_reached = reached
  end

  def lock : Nil
    @take_count.add(1)
    if next_lock_reached = @next_lock_reached
      @next_lock_reached = nil
      next_lock_reached.send(nil)
    end
    super
  end
end

class Beryl::TLS::Socket
  # Lets a spec count the takes of the write lock.
  def write_mutex_for_spec=(mutex : Mutex) : Nil
    @write_mutex = mutex
  end
end

# Wraps the client's end of the socket pair: it counts writes and flushes,
# can hold the next write until the spec releases it, and can refuse
# writes as a connection the peer reset does.
private class ControlledIO < IO
  getter write_count = 0
  getter flush_count = 0
  property? is_refusing_writes = false
  @held_write : {Channel(Nil), Channel(Nil)}? = nil

  def initialize(@io : IO)
  end

  # Holds the next write: *entered* is signaled once it waits inside the
  # write, and it goes on once *release* is.
  def hold_next_write(entered : Channel(Nil), release : Channel(Nil)) : Nil
    @held_write = {entered, release}
  end

  def read(slice : Bytes) : Int32
    @io.read(slice)
  end

  def write(slice : Bytes) : Nil
    raise IO::Error.new("the peer reset the connection") if is_refusing_writes?
    @write_count += 1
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
    @io.write(slice)
  end

  def flush : Nil
    @flush_count += 1
    @io.flush
  end

  def close : Nil
    @io.close
  end
end

# Connects a client over a `ControlledIO` to a server and yields both,
# the client's write lock counted.
private def connect_with_controlled_client(&)
  client_io, server_io = UNIXSocket.pair
  controlled_io = ControlledIO.new(client_io)
  server_channel = Channel(TLS::Socket::Server | Exception).new(1)
  spawn do
    server_channel.send(TLS::Socket::Server.new(server_io, TlsHarness.server_context, sync_close: true))
  rescue error
    server_channel.send(error)
  end
  client = TLS::Socket::Client.new(controlled_io, TlsHarness.client_context, sync_close: true, hostname: "localhost")
  server_result = server_channel.receive
  raise server_result if server_result.is_a?(Exception)
  server = server_result
  server.read_timeout = 5.seconds
  counting_mutex = CountingMutex.new
  client.write_mutex_for_spec = counting_mutex
  begin
    yield client, server, controlled_io, counting_mutex
  rescue failure
    close_after_failure(client, server)
    raise failure
  end
  client.close unless client.closed?
  server.close unless server.closed?
end

# Closes both ends after an example failed, so the failure is what the
# run reports. A writer of a broken example can wait on a full socket
# while it holds the write lock; the server closes first, so that write
# fails and the client close that waits on the lock goes on.
private def close_after_failure(client : TLS::Socket, server : TLS::Socket) : Nil
  begin
    server.close
  rescue IO::Error | TLS::Error
  end
  begin
    client.close
  rescue IO::Error | TLS::Error
  end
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

describe Beryl::TLS::Socket do
  describe "#flush" do
    it "takes the write lock once to seal the gathered plaintext and flush the IO" do
      connect_with_controlled_client do |client, server, _controlled_io, counting_mutex|
        client.print "one message\n"
        counting_mutex.reset_take_count
        client.flush
        counting_mutex.take_count.should eq(1)
        server.gets.should eq("one message")

        # With nothing gathered, a flush only flushes the IO.
        counting_mutex.reset_take_count
        client.flush
        counting_mutex.take_count.should eq(1)

        # A write that flushes on a newline takes it twice: to gather, then to
        # seal and flush.
        client.flush_on_newline = true
        counting_mutex.reset_take_count
        client.print "two\n"
        counting_mutex.take_count.should eq(2)
        server.gets.should eq("two")
      end
    end

    it "sends the gathered plaintext as one record in one write, then flushes the IO once" do
      connect_with_controlled_client do |client, server, controlled_io, _counting_mutex|
        protection = client.@record_layer.write_protection || fail "the client has no write protection"
        sequence_number = protection.sequence_number
        write_count = controlled_io.write_count
        flush_count = controlled_io.flush_count
        client.print "gathered "
        client.print "together\n"
        client.flush
        protection.sequence_number.should eq(sequence_number + 1)
        controlled_io.write_count.should eq(write_count + 1)
        controlled_io.flush_count.should eq(flush_count + 1)
        server.gets.should eq("gathered together")

        # What was sealed is gone: the next flush sends only what followed.
        client.print "after\n"
        client.flush
        protection.sequence_number.should eq(sequence_number + 2)
        server.gets.should eq("after")
      end
    end

    it "keeps a write from another fiber while the gathered plaintext is being sealed" do
      connect_with_controlled_client do |client, server, controlled_io, counting_mutex|
        client.print "a"
        entered = Channel(Nil).new(1)
        release = Channel(Nil).new(1)
        controlled_io.hold_next_write(entered, release)
        flushed = Channel(Nil).new(1)
        spawn(name: "write lock spec flusher") do
          client.flush
        ensure
          flushed.send(nil)
        end
        receive_within_five_seconds(entered, "the flush reaching the IO")
        # The flush holds the lock while it waits in the IO, so the next
        # fiber to come to the lock is the second writer.
        second_writer_at_lock = Channel(Nil).new(1)
        counting_mutex.signal_next_lock(second_writer_at_lock)
        written = Channel(Nil).new(1)
        spawn(name: "write lock spec second writer") do
          client.print "b"
        ensure
          written.send(nil)
        end
        receive_within_five_seconds(second_writer_at_lock, "the second writer reaching the write lock")
        release.send(nil)
        receive_within_five_seconds(flushed, "the flush")
        receive_within_five_seconds(written, "the second write")
        client.flush
        received = Bytes.new(2)
        server.read_fully(received)
        String.new(received).should eq("ab")
      end
    end

    it "sends the KeyUpdate the peer asked for before the data it flushes" do
      TlsHarness.connect(TlsHarness.server_context, TlsHarness.client_context) do |client_result, server_result|
        raise client_result if client_result.is_a?(Exception)
        raise server_result if server_result.is_a?(Exception)
        client, server = client_result, server_result
        client.read_timeout = 5.seconds
        server.read_timeout = 5.seconds
        client.update_keys(request_peer_update: true)
        client.print "ping\n"
        client.flush
        server.gets.should eq("ping")
        server.sent_key_update_count.should eq(0)
        server.print "pong\n"
        server.flush
        server.sent_key_update_count.should eq(1)
        client.gets.should eq("pong")
        # RFC 8446 §4.6.3: the KeyUpdate comes before the record, so the
        # client opened "pong" as the first record under the new key.
        client_read_protection = client.@record_layer.read_protection || fail "the client has no read protection"
        client_read_protection.sequence_number.should eq(1)

        # The KeyUpdate is owed once: the next flush sends none.
        server.print "again\n"
        server.flush
        server.sent_key_update_count.should eq(1)
        client.gets.should eq("again")
        client_read_protection.sequence_number.should eq(2)
      end
    end

    it "sends nothing more once a write failed, and wipes the connection's secrets" do
      connect_with_controlled_client do |client, _server, controlled_io, _counting_mutex|
        client.print "lost\n"
        controlled_io.is_refusing_writes = true
        expect_raises(IO::Error, "the peer reset the connection") { client.flush }
        client.@are_secrets_wiped.should be_true
        controlled_io.is_refusing_writes = false
        write_count = controlled_io.write_count
        client.print "after the failure\n"
        expect_raises(TLS::ConnectionClosed, "the connection failed earlier") { client.flush }
        controlled_io.write_count.should eq(write_count)
      end
    end

    it "refuses a write that waited on the lock while close_write sent close_notify" do
      connect_with_controlled_client do |client, server, controlled_io, counting_mutex|
        client.print "last\n"
        entered = Channel(Nil).new(1)
        release = Channel(Nil).new(1)
        controlled_io.hold_next_write(entered, release)
        closed = Channel(Nil).new(1)
        spawn(name: "write lock spec closer") do
          client.close_write
        ensure
          closed.send(nil)
        end
        receive_within_five_seconds(entered, "close_write reaching the IO")
        late_writer_at_lock = Channel(Nil).new(1)
        counting_mutex.signal_next_lock(late_writer_at_lock)
        refused = Channel(Exception?).new(1)
        spawn(name: "write lock spec late writer") do
          # A write of a whole record waits on the lock that close_write
          # holds while it seals what was gathered.
          client.write(Bytes.new(20_000, 'x'.ord.to_u8))
          refused.send(nil)
        rescue error
          refused.send(error)
        end
        receive_within_five_seconds(late_writer_at_lock, "the late write reaching the write lock")
        release.send(nil)
        receive_within_five_seconds(closed, "close_write")
        error = receive_within_five_seconds(refused, "the late write")
        error.should be_a(IO::Error)
        error.try(&.message).should eq("Closed stream (the write side was closed)")
        server.gets.should eq("last")
        server.gets.should be_nil
      end
    end

    it "carries messages from several writer fibers as a valid record stream, each fiber's in order" do
      connect_with_controlled_client do |client, server, _controlled_io, _counting_mutex|
        writer_count = 4
        message_count = 200
        finished = Channel(Exception?).new(writer_count)
        writer_count.times do |writer|
          spawn(name: "write lock spec writer #{writer}") do
            message_count.times do |message|
              client.print "#{writer}:#{message}\n"
              client.flush
            end
            finished.send(nil)
          rescue error
            finished.send(error)
          end
        end
        # The reader runs in its own fiber, so a broken record stream fails
        # the example within seconds instead of stalling the run.
        read = Channel(Array(Int32) | Exception).new(1)
        spawn(name: "write lock spec reader") do
          list_of_last_messages = Array.new(writer_count, -1)
          (writer_count * message_count).times do
            line = server.gets || raise "the stream ended early"
            writer, message = line.split(':').map(&.to_i)
            expected_message = list_of_last_messages[writer] + 1
            raise "writer #{writer} sent message #{message} where #{expected_message} was next" unless message == expected_message
            list_of_last_messages[writer] = message
          end
          read.send(list_of_last_messages)
        rescue error
          read.send(error)
        end
        read_result = receive_within_five_seconds(read, "reading every message")
        fail "the reader stopped: #{read_result.message}" if read_result.is_a?(Exception)
        writer_count.times do
          writer_error = receive_within_five_seconds(finished, "a writer finishing")
          fail "a writer stopped: #{writer_error.message}" if writer_error
        end
        read_result.should eq(Array.new(writer_count, message_count - 1))
      end
    end
  end
end
