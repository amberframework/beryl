require "../../spec_helper"

# Every example wipes a connection's keys on one thread while another thread
# uses them. Execution contexts give the specs real threads; Crystal has
# them by default since 1.21.
{% if Fiber.has_constant?(:ExecutionContext) && Fiber::ExecutionContext.has_constant?(:Parallel) %}
  private alias TLS = Beryl::TLS

  private WIPING_THREADS = Fiber::ExecutionContext::Parallel.new("beryl wipe race specs", 4)
  # Enough records to keep a thread sealing or opening until the wipe lands.
  private RECORD_COUNT = 64
  # Enough wipes for several to land inside a seal or an open.
  private WIPE_COUNT = 400

  # Runs the block on another thread and waits until it is done, failing
  # the example when that takes over five seconds.
  private def run_on_another_thread(&block : ->) : Nil
    finished = Channel(Exception?).new(1)
    WIPING_THREADS.spawn do
      block.call
      finished.send(nil)
    rescue error
      finished.send(error)
    end
    select
    when error = finished.receive
      raise error if error
    when timeout(5.seconds)
      fail "the other thread did not finish within five seconds"
    end
  end

  # A handshake outcome that runs a block, once, when the connection reads
  # the field the spec names: the moment between a check of the connection
  # and the use of its secrets.
  private class OutcomeWithAnInterruption < TLS::HandshakeOutcome
    enum Field
      CipherSuite
      ExporterMasterSecret
      ResumptionMasterSecret
    end

    @interruption : Proc(Nil)?

    def initialize(outcome : TLS::HandshakeOutcome, @field : Field, &interruption : ->)
      super(outcome.cipher_suite, outcome.client_application_traffic_secret, outcome.server_application_traffic_secret,
        outcome.exporter_master_secret, outcome.resumption_master_secret, outcome.alpn_protocol, outcome.server_name,
        outcome.list_of_peer_certificates, outcome.resumed?, outcome.peer_record_size_limit, outcome.group)
      @interruption = interruption
    end

    def cipher_suite : TLS::CipherSuite
      interrupt(Field::CipherSuite)
      super
    end

    def exporter_master_secret : Bytes
      interrupt(Field::ExporterMasterSecret)
      super
    end

    def resumption_master_secret : Bytes
      interrupt(Field::ResumptionMasterSecret)
      super
    end

    private def interrupt(field : Field) : Nil
      return unless field == @field
      interruption = @interruption
      @interruption = nil
      interruption.call if interruption
    end
  end

  # Runs a block, once, at the first read or the first write.
  private class InterruptedIO < IO
    enum Operation
      Read
      Write
    end

    property interruption : Proc(Nil)? = nil

    def initialize(@io : IO, @operation : Operation)
    end

    def read(slice : Bytes) : Int32
      interrupt(Operation::Read)
      @io.read(slice)
    end

    def write(slice : Bytes) : Nil
      interrupt(Operation::Write)
      @io.write(slice)
    end

    private def interrupt(operation : Operation) : Nil
      return unless operation == @operation
      interruption = @interruption
      @interruption = nil
      interruption.call if interruption
    end
  end

  # Connects a client and a server and yields both, with the client's
  # context.
  private def with_connection(&)
    client_context = TlsHarness.client_context
    TlsHarness.connect(TlsHarness.server_context, client_context) do |client, server|
      raise client if client.is_a?(Exception)
      raise server if server.is_a?(Exception)
      yield client, server, client_context
    end
  end

  # Has another thread close *client* when it next reads *field* of its
  # handshake outcome.
  private def close_when_reading(field : OutcomeWithAnInterruption::Field, client : TLS::Socket::Client) : Nil
    outcome = client.@outcome || fail "the client has no handshake outcome"
    client.outcome_for_spec = OutcomeWithAnInterruption.new(outcome, field) { run_on_another_thread { client.close } }
  end

  private def expect_record_keys_wiped(socket : TLS::Socket) : Nil
    {socket.@record_layer.read_protection, socket.@record_layer.write_protection}.each do |protection|
      fail "the connection has no record protection" unless protection
      protection.authenticated_encryption_for_spec.is_wiped?.should be_true
    end
  end

  describe Beryl::TLS::Socket do
    describe "#read" do
      it "stores no session ticket whose key was derived while another thread closed the connection" do
        with_connection do |client, server, client_context|
          server.print "x"
          server.flush
          close_when_reading(:resumption_master_secret, client)
          expect_raises(IO::Error, "Closed stream") { client.read(Bytes.new(1)) }
          client_context.session_cache.size.should eq(0)
        end
      end

      it "wipes the keys of a KeyUpdate handled while another thread closed the connection" do
        with_connection do |client, server, _client_context|
          server.print "x"
          server.flush
          # Reads past the session tickets.
          client.read_byte.should eq('x'.ord)
          server.update_keys
          server.print "y"
          server.flush
          # The IO stays open, so a read that went on would meet the next
          # record.
          client.sync_close = false
          close_when_reading(:cipher_suite, client)
          expect_raises(IO::Error, "Closed stream") { client.read(Bytes.new(1)) }
          client.@server_application_secret.all?(&.zero?).should be_true
          expect_record_keys_wiped(client)
        ensure
          client.@io.close
        end
      end
    end

    describe "#export_keying_material" do
      it "returns nothing derived while another thread closed the connection" do
        with_connection do |client, _server, _client_context|
          close_when_reading(:exporter_master_secret, client)
          expect_raises(TLS::ConnectionClosed, "secrets were wiped") { client.export_keying_material("EXPORTER-spec", Bytes.empty, 32) }
        end
      end

      it "returns the connection's material or raises while another thread closes it at any moment" do
        50.times do
          with_connection do |client, _server, _client_context|
            material = client.export_keying_material("EXPORTER-spec", Bytes.empty, 32)
            closed = Channel(Nil).new(1)
            WIPING_THREADS.spawn do
              client.close
            ensure
              closed.send(nil)
            end
            expect_raises(TLS::ConnectionClosed, "secrets were wiped") do
              loop { client.export_keying_material("EXPORTER-spec", Bytes.empty, 32).should eq(material) }
            end
            closed.receive
          end
        end
      end
    end

    describe "#accept" do
      {InterruptedIO::Operation::Read, InterruptedIO::Operation::Write}.each do |operation|
        it "refuses a handshake another thread closed at its first #{operation.to_s.downcase}, and wipes its keys" do
          client_io, server_io = UNIXSocket.pair
          interrupted_io = InterruptedIO.new(server_io, operation)
          server = TLS::Socket::Server.new(interrupted_io, TlsHarness.server_context, accept: false)
          interrupted_io.interruption = -> { run_on_another_thread { server.close } }
          client_finished = Channel(Nil).new(1)
          spawn do
            TLS::Socket::Client.new(client_io, TlsHarness.client_context, hostname: "localhost")
          rescue IO::Error | TLS::Error
            # The server may end the handshake first.
          ensure
            client_finished.send(nil)
          end
          begin
            expect_raises(IO::Error, "Closed stream") { server.accept }
            server.@outcome.should be_nil
            expect_record_keys_wiped(server)
          ensure
            server_io.close
            client_finished.receive
            client_io.close
          end
        end
      end
    end
  end

  describe Beryl::TLS::RecordProtection do
    {% for suite in %w[TLS_AES_128_GCM_SHA256 TLS_CHACHA20_POLY1305_SHA256] %}
      context "wiped by another thread at any moment, under {{ suite.id }}" do
        suite = TLS::CipherSuite::{{ suite.id }}
        traffic_secret = Bytes.new(suite.hash_algorithm.bytesize, 7_u8)
        content = Bytes.new(16_384, 65_u8)

        it "opens each record to its content or raises KeyWiped" do
          sender = TLS::RecordProtection.new(suite, traffic_secret)
          list_of_records = Array.new(RECORD_COUNT) { sender.seal(TLS::ContentType::ApplicationData, content) }
          WIPE_COUNT.times do
            receiver = TLS::RecordProtection.new(suite, traffic_secret)
            WIPING_THREADS.spawn { receiver.wipe }
            begin
              list_of_records.each do |record|
                opened = receiver.open(record[0, TLS::RecordProtection::HEADER_BYTESIZE], record + TLS::RecordProtection::HEADER_BYTESIZE)
                opened.should eq({TLS::ContentType::ApplicationData, content})
              end
            rescue Beryl::Crypto::KeyWiped
            end
          end
        end

        it "seals each record under its whole key or raises KeyWiped" do
          reference = TLS::RecordProtection.new(suite, traffic_secret)
          list_of_records = Array.new(RECORD_COUNT) { reference.seal(TLS::ContentType::ApplicationData, content) }
          WIPE_COUNT.times do
            sender = TLS::RecordProtection.new(suite, traffic_secret)
            WIPING_THREADS.spawn { sender.wipe }
            begin
              list_of_records.each do |record|
                is_whole = sender.seal(TLS::ContentType::ApplicationData, content) == record
                is_whole.should be_true
              end
            rescue Beryl::Crypto::KeyWiped
            end
          end
        end
      end
    {% end %}
  end
{% end %}
