require "../../spec_helper"

private alias TLS = Beryl::TLS

# An IO that passes reads through to *io* until `#start_script` is called.
# From then on each read hands out the next delivered chunk, the way one
# read from the kernel hands out what has arrived, and is counted. Writes
# always pass through. A read with no chunk delivered raises, so a spec
# never waits on bytes that will not come.
private class ScriptableIO < IO
  getter read_count = 0
  @list_of_chunks = Deque(Bytes).new
  @is_scripted = false

  def initialize(@io : IO)
  end

  def start_script : Nil
    @is_scripted = true
  end

  def deliver(chunk : Bytes) : Nil
    @list_of_chunks << chunk
  end

  def count_of_chunks_left : Int32
    @list_of_chunks.size
  end

  def read(slice : Bytes) : Int32
    return @io.read(slice) unless @is_scripted
    @read_count += 1
    chunk = @list_of_chunks.shift? || raise "a read with nothing delivered"
    count = Math.min(slice.size, chunk.size)
    chunk[0, count].copy_to(slice)
    @list_of_chunks.unshift(chunk + count) if count < chunk.size
    count
  end

  def write(slice : Bytes) : Nil
    @io.write(slice)
  end

  def flush : Nil
    @io.flush
  end

  def close : Nil
    @io.close
  end
end

# Runs a real handshake over a socket pair (the server sending no session
# tickets, so nothing follows its Finished), then scripts what the client
# reads. Yields the client, the server, the client's raw end of the pair
# (where the server's records arrive) and the client's scripted IO.
private def connect_with_scripted_client(&)
  raw_client_io, server_io = UNIXSocket.pair
  scripted_io = ScriptableIO.new(raw_client_io)
  server_context = TlsHarness.server_context
  server_context.session_ticket_count = 0
  server_result = Channel(TLS::Socket::Server | Exception).new(1)
  spawn do
    server_result.send(TLS::Socket::Server.new(server_io, server_context, sync_close: true))
  rescue error
    server_io.close
    server_result.send(error)
  end
  client = TLS::Socket::Client.new(scripted_io, TlsHarness.client_context, sync_close: true, hostname: "localhost")
  server = server_result.receive
  raise server if server.is_a?(Exception)
  scripted_io.start_script
  begin
    yield client, server, raw_client_io, scripted_io
  ensure
    server.close
    client.close
  end
end

# Has *server* seal *plaintext* into one record and returns that record as
# it reached the client's raw end, unread by the client.
private def sealed_record(server : TLS::Socket::Server, raw_client_io : IO, plaintext : String) : Bytes
  server.print plaintext
  server.flush
  header = Bytes.new(5)
  raw_client_io.read_fully(header)
  body = Bytes.new((header[3].to_i << 8) | header[4].to_i)
  raw_client_io.read_fully(body)
  header + body
end

# Reads exactly *bytesize* bytes from *socket*.
private def read_exactly(socket : IO, bytesize : Int32) : String
  bytes = Bytes.new(bytesize)
  socket.read_fully(bytes)
  String.new(bytes)
end

# Runs the block in a fiber and fails when it does not return within one
# second, so a call that blocks shows up as a failure rather than a hang.
private def within_one_second(&block : -> Bool) : Bool
  result = Channel(Bool).new(1)
  spawn { result.send(block.call) }
  select
  when answer = result.receive
    answer
  when timeout(1.second)
    fail "the call blocked"
  end
end

private HTTP_RESPONSE = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"

describe "Beryl::TLS::Socket#holds_unread_bytes?" do
  it "is false after a response read exactly to its end with nothing else received" do
    connect_with_scripted_client do |client, server, raw_client_io, scripted_io|
      scripted_io.deliver(sealed_record(server, raw_client_io, HTTP_RESPONSE))
      read_exactly(client, HTTP_RESPONSE.bytesize).should eq(HTTP_RESPONSE)
      scripted_io.count_of_chunks_left.should eq(0)
      client.holds_unread_bytes?.should be_false
    end
  end

  it "is true while extra plaintext from the response's record is unread" do
    connect_with_scripted_client do |client, server, raw_client_io, scripted_io|
      scripted_io.deliver(sealed_record(server, raw_client_io, HTTP_RESPONSE + "STRAY!"))
      read_exactly(client, HTTP_RESPONSE.bytesize).should eq(HTTP_RESPONSE)
      client.count_of_unread_plaintext_bytes.should eq(6)
      client.holds_unread_bytes?.should be_true
      read_exactly(client, 6).should eq("STRAY!")
      client.holds_unread_bytes?.should be_false
    end
  end

  it "is true when a second whole record arrived in the same read and is still unopened" do
    connect_with_scripted_client do |client, server, raw_client_io, scripted_io|
      # A large first exchange grows the client's read-ahead buffer, so the
      # next read takes the response and the stray record together.
      scripted_io.deliver(sealed_record(server, raw_client_io, "w" * 1000))
      read_exactly(client, 1000)
      response_record = sealed_record(server, raw_client_io, HTTP_RESPONSE)
      stray_record = sealed_record(server, raw_client_io, "STRAY!")
      scripted_io.deliver(response_record + stray_record)

      read_exactly(client, HTTP_RESPONSE.bytesize).should eq(HTTP_RESPONSE)
      scripted_io.count_of_chunks_left.should eq(0)
      client.count_of_unread_plaintext_bytes.should eq(0)
      reads_before = scripted_io.read_count
      client.holds_unread_bytes?.should be_true
      scripted_io.read_count.should eq(reads_before)

      read_exactly(client, 6).should eq("STRAY!")
      client.holds_unread_bytes?.should be_false
    end
  end

  it "is true when only part of a second record has arrived" do
    connect_with_scripted_client do |client, server, raw_client_io, scripted_io|
      scripted_io.deliver(sealed_record(server, raw_client_io, "w" * 1000))
      read_exactly(client, 1000)
      response_record = sealed_record(server, raw_client_io, HTTP_RESPONSE)
      stray_record = sealed_record(server, raw_client_io, "STRAY!")
      scripted_io.deliver(response_record + stray_record[0, 3])

      read_exactly(client, HTTP_RESPONSE.bytesize).should eq(HTTP_RESPONSE)
      scripted_io.count_of_chunks_left.should eq(0)
      client.count_of_unread_plaintext_bytes.should eq(0)
      reads_before = scripted_io.read_count
      client.holds_unread_bytes?.should be_true
      scripted_io.read_count.should eq(reads_before)

      scripted_io.deliver(stray_record + 3)
      read_exactly(client, 6).should eq("STRAY!")
      client.holds_unread_bytes?.should be_false
    end
  end

  it "answers without reading or blocking while nothing has arrived" do
    connect_with_scripted_client do |client, server, raw_client_io, scripted_io|
      reads_before = scripted_io.read_count
      within_one_second { client.holds_unread_bytes? }.should be_false
      within_one_second { server.holds_unread_bytes? }.should be_false
      scripted_io.read_count.should eq(reads_before)
    end
  end
end
