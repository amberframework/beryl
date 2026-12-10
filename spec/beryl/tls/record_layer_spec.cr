require "../../spec_helper"

private alias TLS = Beryl::TLS
private alias Trace = Rfc8448Trace

private SUITE = TLS::CipherSuite::TLS_AES_128_GCM_SHA256

private def secret(section : Int32, label : String) : Bytes
  Trace.field(section, "server", "derive secret \"tls13 #{label}\"", "expanded")
end

# Returns a protection that has already used *count* sequence numbers.
private def protection_at(traffic_secret : Bytes, count : Int32) : TLS::RecordProtection
  protection = TLS::RecordProtection.new(SUITE, traffic_secret)
  count.times { protection.seal(TLS::ContentType::ApplicationData, Bytes.empty) }
  protection
end

private def record_step(section : Int32, actor : String, title : String, occurrence : Int32 = 1) : {Bytes, Bytes}
  step = Trace.step(section, actor, title, occurrence)
  {step.field("payload"), step.field("complete record")}
end

private def plaintext_record(content_type : TLS::ContentType, content : Bytes) : Bytes
  Bytes[content_type.value, 3, 3, (content.size >> 8).to_u8, (content.size & 0xFF).to_u8] + content
end

private def layer_reading(bytes : Bytes, limits : TLS::Limits = TLS::Limits.new) : TLS::RecordLayer
  TLS::RecordLayer.new(IO::Memory.new(bytes), limits)
end

private def expect_alert(description : TLS::AlertDescription, &)
  error = expect_raises(TLS::Error) { yield }
  error.alert_description.should eq(description)
end

# An IO that keeps the size of each write it is given.
private class WriteSizeRecordingIO < IO
  getter list_of_write_bytesizes = [] of Int32

  def read(slice : Bytes) : Int32
    0
  end

  def write(slice : Bytes) : Nil
    @list_of_write_bytesizes << slice.size
  end
end

describe Beryl::TLS::RecordProtection do
  context "RFC 8448 §3, every protected record" do
    list_of_cases = [
      {"server", "send handshake record", 2, "s hs traffic", 0, TLS::ContentType::Handshake},
      {"client", "send handshake record", 2, "c hs traffic", 0, TLS::ContentType::Handshake},
      {"server", "send handshake record", 3, "s ap traffic", 0, TLS::ContentType::Handshake},
      {"client", "send application_data record", 1, "c ap traffic", 0, TLS::ContentType::ApplicationData},
      {"server", "send application_data record", 1, "s ap traffic", 1, TLS::ContentType::ApplicationData},
      {"client", "send alert record", 1, "c ap traffic", 1, TLS::ContentType::Alert},
      {"server", "send alert record", 1, "s ap traffic", 2, TLS::ContentType::Alert},
    ]
    list_of_cases.each do |(actor, title, occurrence, label, sequence_number, content_type)|
      it "seals and opens the #{actor}'s \"#{title}\" (#{label}, sequence number #{sequence_number})" do
        # The first "send handshake record" of each side is plaintext.
        payload, complete_record = record_step(3, actor, title, occurrence)
        protection_at(secret(3, label), sequence_number).seal(content_type, payload).should eq(complete_record)
        opened = protection_at(secret(3, label), sequence_number).open(complete_record[0, 5], complete_record[5..]) || fail "the record did not open"
        opened.should eq({content_type, payload})
      end
    end
  end

  context "RFC 8448 §5, the protected handshake records after a HelloRetryRequest" do
    it "seals and opens the server's flight and the client's Finished" do
      payload, complete_record = record_step(5, "server", "send handshake record", 3)
      protection_at(secret(5, "s hs traffic"), 0).seal(TLS::ContentType::Handshake, payload).should eq(complete_record)
      payload, complete_record = record_step(5, "client", "send handshake record", 3)
      protection_at(secret(5, "c hs traffic"), 0).seal(TLS::ContentType::Handshake, payload).should eq(complete_record)
    end
  end

  describe "#open" do
    it "returns nil for a record whose tag does not match, and keeps its sequence number" do
      payload, complete_record = record_step(3, "client", "send application_data record")
      tampered = complete_record.dup
      tampered[-1] ^= 1
      protection = protection_at(secret(3, "c ap traffic"), 0)
      protection.open(tampered[0, 5], tampered[5..]).should be_nil
      protection.sequence_number.should eq(0)
      protection.open(complete_record[0, 5], complete_record[5..]).should eq({TLS::ContentType::ApplicationData, payload})
    end

    it "reads the content type before the zero padding" do
      sealing = TLS::RecordProtection.new(SUITE, Bytes.new(32, 7))
      record = sealing.seal(TLS::ContentType::ApplicationData, "padded".to_slice, padding_bytesize: 100)
      record.size.should eq(5 + 6 + 1 + 100 + 16)
      TLS::RecordProtection.new(SUITE, Bytes.new(32, 7)).open(record[0, 5], record[5..])
        .should eq({TLS::ContentType::ApplicationData, "padded".to_slice})
    end

    it "refuses an inner plaintext that is all padding" do
      key, iv = TLS::KeySchedule.traffic_key_and_iv(SUITE.hash_algorithm, Bytes.new(32, 7), 16)
      header = Bytes[23, 3, 3, 0, 20]
      ciphertext = Beryl::Crypto::V1::AESGCM.new(key).encrypt(Bytes.new(4), nonce: iv, associated_data: header)
      expect_alert(TLS::AlertDescription::UnexpectedMessage) do
        TLS::RecordProtection.new(SUITE, Bytes.new(32, 7)).open(header, ciphertext)
      end
    end
  end

  it "seals into reused buffers the same records it seals into new ones, and opens into a reused buffer" do
    traffic_secret = Bytes.new(32, 3)
    record_storage = Bytes.new(64, 0xEE)
    scratch = Bytes.new(64, 0xEE)
    reused = TLS::RecordProtection.new(SUITE, traffic_secret)
    fresh = TLS::RecordProtection.new(SUITE, traffic_secret)
    reader = TLS::RecordProtection.new(SUITE, traffic_secret)
    plaintext_storage = Bytes.new(64, 0xEE)
    ["first", "a second, longer record", ""].each do |text|
      record = reused.seal(TLS::ContentType::ApplicationData, text.to_slice, into: record_storage, scratch: scratch)
      record.should eq(fresh.seal(TLS::ContentType::ApplicationData, text.to_slice))
      reader.open(record[0, 5], record[5..], into: plaintext_storage).should eq({TLS::ContentType::ApplicationData, text.to_slice})
    end
  end

  it "works for every suite" do
    TLS::CipherSuite.each do |suite|
      traffic_secret = Bytes.new(suite.hash_algorithm.bytesize, 9)
      record = TLS::RecordProtection.new(suite, traffic_secret).seal(TLS::ContentType::ApplicationData, "every suite".to_slice)
      TLS::RecordProtection.new(suite, traffic_secret).open(record[0, 5], record[5..])
        .should eq({TLS::ContentType::ApplicationData, "every suite".to_slice})
    end
  end
end

describe Beryl::TLS::RecordLayer do
  describe "#read_handshake_message" do
    it "splits the server's protected flight of RFC 8448 §3 into its four messages" do
      _, complete_record = record_step(3, "server", "send handshake record", 2)
      layer = layer_reading(complete_record)
      layer.read_protection = protection_at(secret(3, "s hs traffic"), 0)
      %w(EncryptedExtensions Certificate CertificateVerify Finished).each do |message_name|
        article = message_name.starts_with?('E') ? "an" : "a"
        layer.read_handshake_message.should eq(Trace.field(3, "server", "construct #{article} #{message_name} handshake message", message_name))
      end
      layer.handshake_buffer_empty?.should be_true
    end

    it "reassembles a message split over records and skips one compatibility change_cipher_spec before it" do
      message = Bytes[1, 0, 0, 5, 1, 2, 3, 4, 5]
      bytes = plaintext_record(TLS::ContentType::ChangeCipherSpec, Bytes[1]) +
              plaintext_record(TLS::ContentType::Handshake, message[0, 3]) +
              plaintext_record(TLS::ContentType::Handshake, message[3..])
      layer_reading(bytes).read_handshake_message.should eq(message)
    end

    it "lets the reassembly buffers go once no part of a message is waiting" do
      message = Bytes[TLS::HandshakeType::Finished.value, 0, 0, 40] + Bytes.new(40, 9)
      bytes = plaintext_record(TLS::ContentType::Handshake, message[0, 10]) + plaintext_record(TLS::ContentType::Handshake, message[10, 20]) +
              plaintext_record(TLS::ContentType::Handshake, message[30..])
      layer = layer_reading(bytes)
      layer.read_handshake_message.should eq(message)
      layer.handshake_buffer_empty?.should be_true
      layer.buffer_bytesizes[:handshake].should eq(0)
    end

    it "refuses a change_cipher_spec between the fragments of a handshake message (unexpected_message)" do
      message = Bytes[1, 0, 0, 5, 1, 2, 3, 4, 5]
      bytes = plaintext_record(TLS::ContentType::Handshake, message[0, 3]) +
              plaintext_record(TLS::ContentType::ChangeCipherSpec, Bytes[1]) +
              plaintext_record(TLS::ContentType::Handshake, message[3..])
      expect_alert(TLS::AlertDescription::UnexpectedMessage) { layer_reading(bytes).read_handshake_message }
    end

    it "refuses a change_cipher_spec while they are turned off (unexpected_message)" do
      layer = layer_reading(plaintext_record(TLS::ContentType::ChangeCipherSpec, Bytes[1]))
      layer.is_change_cipher_spec_allowed = false
      expect_alert(TLS::AlertDescription::UnexpectedMessage) { layer.read_handshake_message }
    end

    it "refuses a second change_cipher_spec, or one that is not the single byte 1" do
      ccs = plaintext_record(TLS::ContentType::ChangeCipherSpec, Bytes[1])
      expect_alert(TLS::AlertDescription::UnexpectedMessage) { layer_reading(ccs + ccs).read_handshake_message }
      expect_alert(TLS::AlertDescription::UnexpectedMessage) do
        layer_reading(plaintext_record(TLS::ContentType::ChangeCipherSpec, Bytes[2])).read_handshake_message
      end
    end

    it "refuses a plaintext record over 2^14 bytes" do
      expect_alert(TLS::AlertDescription::RecordOverflow) do
        layer_reading(plaintext_record(TLS::ContentType::Handshake, Bytes.new(16_385, 1))).read_handshake_message
      end
    end

    it "refuses a ciphertext record over 16,640 bytes before reading it" do
      header = Bytes[23, 3, 3, (16_641 >> 8).to_u8, (16_641 & 0xFF).to_u8]
      layer = layer_reading(header)
      layer.read_protection = TLS::RecordProtection.new(SUITE, Bytes.new(32))
      expect_alert(TLS::AlertDescription::RecordOverflow) { layer.read_handshake_message }
    end

    it "refuses a protected record whose plaintext is over 2^14 bytes" do
      key, iv = TLS::KeySchedule.traffic_key_and_iv(SUITE.hash_algorithm, Bytes.new(32, 3), 16)
      inner = Bytes.new(16_386, 1)
      inner[-1] = TLS::ContentType::Handshake.value
      length = inner.size + 16
      header = Bytes[23, 3, 3, (length >> 8).to_u8, (length & 0xFF).to_u8]
      record = header + Beryl::Crypto::V1::AESGCM.new(key).encrypt(inner, nonce: iv, associated_data: header)
      layer = layer_reading(record)
      layer.read_protection = TLS::RecordProtection.new(SUITE, Bytes.new(32, 3))
      expect_alert(TLS::AlertDescription::RecordOverflow) { layer.read_handshake_message }
    end

    it "refuses a protected record whose inner plaintext, padding included, is over 2^14 + 1 bytes" do
      key, iv = TLS::KeySchedule.traffic_key_and_iv(SUITE.hash_algorithm, Bytes.new(32, 3), 16)
      # 16,384 bytes of content, its type, then one byte of padding.
      inner = Bytes.new(16_386, 1)
      inner[16_384] = TLS::ContentType::ApplicationData.value
      inner[16_385] = 0
      length = inner.size + 16
      header = Bytes[23, 3, 3, (length >> 8).to_u8, (length & 0xFF).to_u8]
      record = header + Beryl::Crypto::V1::AESGCM.new(key).encrypt(inner, nonce: iv, associated_data: header)
      layer = layer_reading(record)
      layer.read_protection = TLS::RecordProtection.new(SUITE, Bytes.new(32, 3))
      expect_alert(TLS::AlertDescription::RecordOverflow) { layer.read_after_handshake }
    end

    it "refuses a record that fails authentication" do
      _, complete_record = record_step(3, "server", "send handshake record", 2)
      tampered = complete_record.dup
      tampered[40] ^= 0x80
      layer = layer_reading(tampered)
      layer.read_protection = protection_at(secret(3, "s hs traffic"), 0)
      expect_alert(TLS::AlertDescription::BadRecordMac) { layer.read_handshake_message }
    end

    it "refuses a protected record whose outer type is not application_data" do
      _, complete_record = record_step(3, "server", "send handshake record", 2)
      relabeled = complete_record.dup
      relabeled[0] = TLS::ContentType::Handshake.value
      layer = layer_reading(relabeled)
      layer.read_protection = protection_at(secret(3, "s hs traffic"), 0)
      expect_alert(TLS::AlertDescription::UnexpectedMessage) { layer.read_handshake_message }
    end

    it "refuses plaintext application data and a zero-length handshake fragment" do
      expect_alert(TLS::AlertDescription::UnexpectedMessage) do
        layer_reading(plaintext_record(TLS::ContentType::ApplicationData, Bytes[1])).read_handshake_message
      end
      expect_alert(TLS::AlertDescription::UnexpectedMessage) do
        layer_reading(plaintext_record(TLS::ContentType::Handshake, Bytes.empty)).read_handshake_message
      end
    end

    it "refuses a handshake message longer than the limit as soon as its header arrives" do
      header = Bytes[1, 0x01, 0x11, 0x71] # 70,001 bytes declared
      expect_alert(TLS::AlertDescription::IllegalParameter) do
        layer_reading(plaintext_record(TLS::ContentType::Handshake, header)).read_handshake_message
      end
    end

    it "refuses an alert inside a handshake message, and an alert that is not two bytes" do
      bytes = plaintext_record(TLS::ContentType::Handshake, Bytes[1, 0, 0, 9]) + plaintext_record(TLS::ContentType::Alert, Bytes[2, 40])
      expect_alert(TLS::AlertDescription::UnexpectedMessage) { layer_reading(bytes).read_handshake_message }
      expect_alert(TLS::AlertDescription::DecodeError) do
        layer_reading(plaintext_record(TLS::ContentType::Alert, Bytes[2, 40, 0])).read_handshake_message
      end
    end

    it "refuses a record of an unknown type from its header, before reading its body (unexpected_message)" do
      # An SSL 2.0 ClientHello header: its length is never waited for.
      expect_alert(TLS::AlertDescription::UnexpectedMessage) { layer_reading(Bytes[0x80, 0x2e, 1, 3, 4]).read_handshake_message }
    end

    it "reassembles a large handshake message sent one byte per record in linear time" do
      message = Bytes.new(4 + 60_000, 7_u8)
      message[0] = 1_u8
      message[1] = 0_u8
      message[2] = (60_000 >> 8).to_u8
      message[3] = (60_000 & 0xFF).to_u8
      input = IO::Memory.new
      message.each { |byte| input.write(plaintext_record(TLS::ContentType::Handshake, Bytes[byte])) }
      started = Time.instant
      layer_reading(input.to_slice).read_handshake_message.should eq(message)
      (Time.instant - started).should be < 2.seconds
    end

    it "refuses an empty alert record (unexpected_message)" do
      expect_alert(TLS::AlertDescription::UnexpectedMessage) do
        layer_reading(plaintext_record(TLS::ContentType::Alert, Bytes.empty)).read_handshake_message
      end
    end

    it "refuses application data during the handshake, an empty record included (unexpected_message)" do
      writer = TLS::RecordProtection.new(SUITE, Bytes.new(32, 5))
      layer = layer_reading(writer.seal(TLS::ContentType::ApplicationData, Bytes.empty))
      layer.read_protection = TLS::RecordProtection.new(SUITE, Bytes.new(32, 5))
      expect_alert(TLS::AlertDescription::UnexpectedMessage) { layer.read_handshake_message }
    end

    it "reads a plaintext alert under protection only while plaintext alerts are accepted" do
      record = plaintext_record(TLS::ContentType::Alert, Bytes[2, TLS::AlertDescription::BadCertificate.value])
      layer = layer_reading(record)
      layer.read_protection = TLS::RecordProtection.new(SUITE, Bytes.new(32, 5))
      expect_alert(TLS::AlertDescription::UnexpectedMessage) { layer.read_handshake_message }

      layer = layer_reading(record)
      layer.read_protection = TLS::RecordProtection.new(SUITE, Bytes.new(32, 5))
      layer.is_accepting_plaintext_alerts = true
      error = expect_raises(TLS::UnauthenticatedAlert) { layer.read_handshake_message }
      error.alert_description.should eq(TLS::AlertDescription::BadCertificate)
    end

    it "refuses a protected record over its own record_size_limit before opening it (record_overflow)" do
      traffic_secret = Bytes.new(32, 7)
      record = TLS::RecordProtection.new(SUITE, traffic_secret).seal(TLS::ContentType::ApplicationData, Bytes.new(200, 1))
      layer = layer_reading(record)
      layer.read_protection = TLS::RecordProtection.new(SUITE, traffic_secret)
      layer.largest_incoming_inner_plaintext_bytesize = 200
      expect_alert(TLS::AlertDescription::RecordOverflow) { layer.read_after_handshake }

      layer = layer_reading(record)
      layer.read_protection = TLS::RecordProtection.new(SUITE, traffic_secret)
      layer.largest_incoming_inner_plaintext_bytesize = 201
      layer.read_after_handshake.should eq({TLS::ContentType::ApplicationData, Bytes.new(200, 1)})
    end

    it "raises PeerAlert with the peer's description" do
      error = expect_raises(TLS::PeerAlert) do
        layer_reading(plaintext_record(TLS::ContentType::Alert, Bytes[2, 40])).read_handshake_message
      end
      error.alert_description.should eq(TLS::AlertDescription::HandshakeFailure)
    end

    it "lets one user_canceled warning through and refuses the second in a row" do
      warning = plaintext_record(TLS::ContentType::Alert, Bytes[1, 90])
      message = plaintext_record(TLS::ContentType::Handshake, Bytes[20, 0, 0, 0])
      layer_reading(warning + message).read_handshake_message.should eq(Bytes[20, 0, 0, 0])
      expect_alert(TLS::AlertDescription::UnexpectedMessage) { layer_reading(warning + warning + message).read_handshake_message }
    end
  end

  describe "#read_after_handshake" do
    it "returns application data, then nil at close_notify" do
      sealing = TLS::RecordProtection.new(SUITE, Bytes.new(32, 5))
      bytes = sealing.seal(TLS::ContentType::ApplicationData, "data".to_slice) + sealing.seal(TLS::ContentType::Alert, Bytes[1, 0])
      layer = layer_reading(bytes)
      layer.read_protection = TLS::RecordProtection.new(SUITE, Bytes.new(32, 5))
      layer.read_after_handshake.should eq({TLS::ContentType::ApplicationData, "data".to_slice})
      layer.read_after_handshake.should be_nil
      layer.peer_closed?.should be_true
    end

    it "accepts 32 empty records in a row and refuses the 33rd" do
      [32, 33].each do |count|
        sealing = TLS::RecordProtection.new(SUITE, Bytes.new(32, 5))
        bytes = IO::Memory.new
        count.times { bytes.write(sealing.seal(TLS::ContentType::ApplicationData, Bytes.empty)) }
        bytes.write(sealing.seal(TLS::ContentType::ApplicationData, "x".to_slice))
        layer = layer_reading(bytes.to_slice)
        layer.read_protection = TLS::RecordProtection.new(SUITE, Bytes.new(32, 5))
        if count == 32
          layer.read_after_handshake.should eq({TLS::ContentType::ApplicationData, "x".to_slice})
        else
          expect_alert(TLS::AlertDescription::UnexpectedMessage) { layer.read_after_handshake }
        end
      end
    end

    it "sizes its read buffers to the first record and grows them for a 16 KiB record after small ones" do
      sealing = TLS::RecordProtection.new(SUITE, Bytes.new(32, 5))
      small_record = sealing.seal(TLS::ContentType::ApplicationData, "small".to_slice)
      second_small_record = sealing.seal(TLS::ContentType::ApplicationData, "small".to_slice)
      large_content = Bytes.new(16_384) { |index| (index % 251).to_u8 }
      large_record = sealing.seal(TLS::ContentType::ApplicationData, large_content)
      layer = layer_reading(small_record + second_small_record + large_record)
      layer.read_protection = TLS::RecordProtection.new(SUITE, Bytes.new(32, 5))

      2.times { layer.read_after_handshake.should eq({TLS::ContentType::ApplicationData, "small".to_slice}) }
      layer.buffer_bytesizes[:read].should eq(small_record.size)
      layer.buffer_bytesizes[:read_plaintext].should eq(small_record.size - 5)

      layer.read_after_handshake.should eq({TLS::ContentType::ApplicationData, large_content})
      layer.buffer_bytesizes[:read].should eq(large_record.size)
      layer.buffer_bytesizes[:read_plaintext].should eq(large_record.size - 5)
      large_record.size.should be <= TLS::RecordLayer::LARGEST_RECORD_BYTESIZE
    end

    it "refuses application data that interrupts a handshake message" do
      sealing = TLS::RecordProtection.new(SUITE, Bytes.new(32, 5))
      bytes = sealing.seal(TLS::ContentType::Handshake, Bytes[4, 0, 0, 10, 0]) + sealing.seal(TLS::ContentType::ApplicationData, "x".to_slice)
      layer = layer_reading(bytes)
      layer.read_protection = TLS::RecordProtection.new(SUITE, Bytes.new(32, 5))
      expect_alert(TLS::AlertDescription::UnexpectedMessage) { layer.read_after_handshake }
    end

    it "skips refused 0-RTT records within the budget, then reads the next record that opens" do
      early = TLS::RecordProtection.new(SUITE, Bytes.new(32, 1))
      handshake = TLS::RecordProtection.new(SUITE, Bytes.new(32, 2))
      bytes = early.seal(TLS::ContentType::ApplicationData, Bytes.new(1000)) + handshake.seal(TLS::ContentType::Handshake, Bytes[20, 0, 0, 0])
      layer = layer_reading(bytes)
      layer.read_protection = TLS::RecordProtection.new(SUITE, Bytes.new(32, 2))
      layer.early_data_skip_budget = 16_384
      layer.read_handshake_message.should eq(Bytes[20, 0, 0, 0])
      layer.early_data_skip_budget.should eq(0)

      over_budget = layer_reading(early.seal(TLS::ContentType::ApplicationData, Bytes.new(2000)))
      over_budget.read_protection = TLS::RecordProtection.new(SUITE, Bytes.new(32, 2))
      over_budget.early_data_skip_budget = 1000
      expect_alert(TLS::AlertDescription::BadRecordMac) { over_budget.read_handshake_message }
    end
  end

  describe "#write_application_data" do
    it "splits data into records of at most 2^14 bytes, or the peer's record size limit" do
      output = IO::Memory.new
      layer = TLS::RecordLayer.new(output)
      layer.write_protection = TLS::RecordProtection.new(SUITE, Bytes.new(32, 4))
      layer.write_application_data(Bytes.new(40_000, 1))
      reader = layer_reading(output.to_slice)
      reader.read_protection = TLS::RecordProtection.new(SUITE, Bytes.new(32, 4))
      list_of_sizes = (1..3).map { (reader.read_after_handshake || fail "missing record")[1].size }
      list_of_sizes.should eq([16_384, 16_384, 7_232])

      output = IO::Memory.new
      layer = TLS::RecordLayer.new(output)
      layer.largest_outgoing_fragment_bytesize = 63
      layer.write_protection = TLS::RecordProtection.new(SUITE, Bytes.new(32, 4))
      layer.write_application_data(Bytes.new(100, 1))
      output.size.should eq(2 * 5 + 63 + 37 + 2 * 17)
    end

    it "sizes its write buffers to the first record and grows them for a 16 KiB record after small ones" do
      output = IO::Memory.new
      layer = TLS::RecordLayer.new(output)
      layer.write_protection = TLS::RecordProtection.new(SUITE, Bytes.new(32, 4))
      2.times { layer.write_application_data("small".to_slice) }
      # A header, the content and its type, and the tag.
      layer.buffer_bytesizes[:write_record].should eq(5 + 6 + 16)
      layer.buffer_bytesizes[:write_scratch].should eq(6)

      layer.write_application_data(Bytes.new(16_384, 1))
      layer.buffer_bytesizes[:write_record].should eq(TLS::RecordLayer::LARGEST_PROTECTED_RECORD_BYTESIZE)
      layer.buffer_bytesizes[:write_scratch].should eq(TLS::RecordProtection::LARGEST_INNER_PLAINTEXT_BYTESIZE)

      reader = layer_reading(output.to_slice)
      reader.read_protection = TLS::RecordProtection.new(SUITE, Bytes.new(32, 4))
      list_of_sizes = (1..3).map { (reader.read_after_handshake || fail "missing record")[1].size }
      list_of_sizes.should eq([5, 5, 16_384])
    end

    it "sends long data in writes of at most one largest record, and keeps at most one gathered" do
      output = WriteSizeRecordingIO.new
      layer = TLS::RecordLayer.new(output)
      layer.write_protection = TLS::RecordProtection.new(SUITE, Bytes.new(32, 4))
      layer.write_application_data(Bytes.new(40_000, 1))
      output.list_of_write_bytesizes.should eq([TLS::RecordLayer::LARGEST_PROTECTED_RECORD_BYTESIZE,
                                                TLS::RecordLayer::LARGEST_PROTECTED_RECORD_BYTESIZE, 5 + 7_232 + 1 + 16])
      layer.gathered_bytesize.should eq(0)
      layer.buffer_bytesizes[:write_record].should eq(TLS::RecordLayer::LARGEST_PROTECTED_RECORD_BYTESIZE)
    end

    it "gathers handshake records until flush, then sends them in one write" do
      output = WriteSizeRecordingIO.new
      layer = TLS::RecordLayer.new(output)
      layer.write_handshake(Bytes[1, 0, 0, 2, 9, 9])
      layer.write_change_cipher_spec
      output.list_of_write_bytesizes.should be_empty
      layer.flush
      output.list_of_write_bytesizes.should eq([5 + 6 + 6])
    end

    it "releases its buffers once nothing waits in them" do
      output = WriteSizeRecordingIO.new
      layer = TLS::RecordLayer.new(output)
      layer.write_protection = TLS::RecordProtection.new(SUITE, Bytes.new(32, 4))
      layer.write_application_data(Bytes.new(1_000, 1))
      layer.release_idle_buffers
      layer.buffer_bytesizes.values.all?(0).should be_true
    end

    it "writes nothing after close_notify" do
      output = IO::Memory.new
      layer = TLS::RecordLayer.new(output)
      layer.write_alert(TLS::AlertLevel::Warning, TLS::AlertDescription::CloseNotify)
      expect_raises(TLS::ConnectionClosed) { layer.write_application_data("late".to_slice) }
    end
  end
end

# Lets a spec start a direction at any sequence number; reaching 2^64 - 2
# by sealing would take centuries.
class Beryl::TLS::RecordProtection
  def sequence_number_for_spec=(@sequence_number : UInt64)
  end
end

private def expect_alert(description : TLS::AlertDescription, message : Regex, &)
  error = expect_raises(TLS::Error, message) { yield }
  error.alert_description.should eq(description)
end

private def protected_record(header_length : Int32, ciphertext : Bytes) : Bytes
  Bytes[23, 3, 3, (header_length >> 8).to_u8, (header_length & 0xFF).to_u8] + ciphertext
end

describe "RFC 8446 record layer boundaries" do
  context "content type 20 to 23 (§5.1)" do
    it "accepts type 20, a compatibility change_cipher_spec" do
      message = Bytes[1, 0, 0, 1, 9]
      bytes = plaintext_record(TLS::ContentType::ChangeCipherSpec, Bytes[1]) + plaintext_record(TLS::ContentType::Handshake, message)
      layer_reading(bytes).read_handshake_message.should eq(message)
    end

    it "accepts type 23 under read protection" do
      record = TLS::RecordProtection.new(SUITE, Bytes.new(32, 5)).seal(TLS::ContentType::ApplicationData, "data".to_slice)
      record[0].should eq(23)
      layer = layer_reading(record)
      layer.read_protection = TLS::RecordProtection.new(SUITE, Bytes.new(32, 5))
      layer.read_after_handshake.should eq({TLS::ContentType::ApplicationData, "data".to_slice})
    end

    it "refuses type 19 and type 24 from the header, before the body is read (unexpected_message)" do
      # The header declares 100 bytes and none follow: reading on would end in IO::EOFError.
      expect_alert(TLS::AlertDescription::UnexpectedMessage, /\Aa record of type 19\z/) do
        layer_reading(Bytes[19, 3, 3, 0, 100]).read_handshake_message
      end
      expect_alert(TLS::AlertDescription::UnexpectedMessage, /\Aa record of type 24\z/) do
        layer_reading(Bytes[24, 3, 3, 0, 100]).read_handshake_message
      end
    end
  end

  context "plaintext fragment of 1 to 2^14 bytes (§5.1)" do
    it "accepts a 1-byte and a 16,384-byte handshake fragment" do
      message = Bytes.new(16_384, 7)
      message[0] = TLS::HandshakeType::Finished.value
      message[1] = 0
      message[2] = (16_380 >> 8).to_u8
      message[3] = (16_380 & 0xFF).to_u8
      bytes = plaintext_record(TLS::ContentType::Handshake, message[0, 1]) + plaintext_record(TLS::ContentType::Handshake, message[1..])
      layer_reading(bytes).read_handshake_message.should eq(message)
      layer_reading(plaintext_record(TLS::ContentType::Handshake, message)).read_handshake_message.should eq(message)
    end

    it "refuses a 0-byte fragment (unexpected_message) and a 16,385-byte one (record_overflow)" do
      expect_alert(TLS::AlertDescription::UnexpectedMessage, /\Aa zero-length handshake fragment\z/) do
        layer_reading(plaintext_record(TLS::ContentType::Handshake, Bytes.empty)).read_handshake_message
      end
      expect_alert(TLS::AlertDescription::RecordOverflow, /\Aa plaintext record of 16385 bytes\z/) do
        layer_reading(plaintext_record(TLS::ContentType::Handshake, Bytes.new(16_385, 1))).read_handshake_message
      end
    end
  end

  context "TLSCiphertext length 17 to 2^14 + 256 (§5.2)" do
    it "opens a 17-byte ciphertext: an empty record, its type and the tag" do
      record = TLS::RecordProtection.new(SUITE, Bytes.new(32, 5)).seal(TLS::ContentType::ApplicationData, Bytes.empty)
      record.size.should eq(5 + 17)
      following = TLS::RecordProtection.new(SUITE, Bytes.new(32, 5))
      following.sequence_number_for_spec = 1_u64
      layer = layer_reading(record + following.seal(TLS::ContentType::ApplicationData, "next".to_slice))
      layer.read_protection = TLS::RecordProtection.new(SUITE, Bytes.new(32, 5))
      layer.read_after_handshake.should eq({TLS::ContentType::ApplicationData, "next".to_slice})
    end

    it "reads a 16,640-byte ciphertext in full, then refuses it by the inner plaintext limit (record_overflow)" do
      # Were the body not read, the layer would raise IO::EOFError instead.
      layer = layer_reading(protected_record(16_640, Bytes.new(16_640, 1)))
      layer.read_protection = TLS::RecordProtection.new(SUITE, Bytes.new(32, 5))
      expect_alert(TLS::AlertDescription::RecordOverflow, /\Aa protected record over the record_size_limit of 16385\z/) do
        layer.read_after_handshake
      end
    end

    it "refuses a 16-byte ciphertext: a forged tag (bad_record_mac), an authentic tag over nothing (unexpected_message)" do
      layer = layer_reading(protected_record(16, Bytes.new(16, 1)))
      layer.read_protection = TLS::RecordProtection.new(SUITE, Bytes.new(32, 5))
      expect_alert(TLS::AlertDescription::BadRecordMac, /\Aa record failed authentication\z/) { layer.read_after_handshake }

      key, iv = TLS::KeySchedule.traffic_key_and_iv(SUITE.hash_algorithm, Bytes.new(32, 5), 16)
      header = Bytes[23, 3, 3, 0, 16]
      layer = layer_reading(header + Beryl::Crypto::V1::AESGCM.new(key).encrypt(Bytes.empty, nonce: iv, associated_data: header))
      layer.read_protection = TLS::RecordProtection.new(SUITE, Bytes.new(32, 5))
      expect_alert(TLS::AlertDescription::UnexpectedMessage, /\Aa protected record with no content type\z/) { layer.read_after_handshake }
    end

    it "refuses a header declaring 16,641 bytes before the body is read (record_overflow)" do
      layer = layer_reading(Bytes[23, 3, 3, (16_641 >> 8).to_u8, (16_641 & 0xFF).to_u8])
      layer.read_protection = TLS::RecordProtection.new(SUITE, Bytes.new(32, 5))
      expect_alert(TLS::AlertDescription::RecordOverflow, /\Aa record of 16641 bytes\z/) { layer.read_after_handshake }
    end
  end

  context "sealing an inner plaintext of 1 to 2^14 + 1 bytes (§5.2, §5.4)" do
    it "seals inner plaintexts of 1 and 16,385 bytes, padding included, that the peer opens" do
      list_of_cases = [{0, 0}, {16_384, 0}, {16_000, 384}]
      list_of_cases.each do |(content_bytesize, padding_bytesize)|
        record = TLS::RecordProtection.new(SUITE, Bytes.new(32, 5))
          .seal(TLS::ContentType::ApplicationData, Bytes.new(content_bytesize, 2), padding_bytesize)
        record.size.should eq(5 + content_bytesize + 1 + padding_bytesize + 16)
        TLS::RecordProtection.new(SUITE, Bytes.new(32, 5)).open(record[0, 5], record[5..])
          .should eq({TLS::ContentType::ApplicationData, Bytes.new(content_bytesize, 2)})
      end
    end

    it "refuses an inner plaintext of 16,386 bytes (internal_error) and keeps its sequence number" do
      protection = TLS::RecordProtection.new(SUITE, Bytes.new(32, 5))
      expect_alert(TLS::AlertDescription::InternalError, /\Aa record of 16386 bytes of inner plaintext\z/) do
        protection.seal(TLS::ContentType::ApplicationData, Bytes.new(16_384, 2), 1)
      end
      protection.sequence_number.should eq(0)
    end
  end

  context "sequence number 0 to 2^64 - 2 (§5.3)" do
    it "seals and opens at sequence number 0 and at 2^64 - 2" do
      [0_u64, UInt64::MAX - 1].each do |sequence_number|
        sealing = TLS::RecordProtection.new(SUITE, Bytes.new(32, 5))
        opening = TLS::RecordProtection.new(SUITE, Bytes.new(32, 5))
        sealing.sequence_number_for_spec = sequence_number
        opening.sequence_number_for_spec = sequence_number
        record = sealing.seal(TLS::ContentType::ApplicationData, "at the edge".to_slice)
        opening.open(record[0, 5], record[5..]).should eq({TLS::ContentType::ApplicationData, "at the edge".to_slice})
        sealing.sequence_number.should eq(sequence_number + 1)
        opening.sequence_number.should eq(sequence_number + 1)
      end
    end

    it "refuses to seal or open at 2^64 - 1 (internal_error), and the layer writes nothing" do
      output = IO::Memory.new
      layer = TLS::RecordLayer.new(output)
      sealing = TLS::RecordProtection.new(SUITE, Bytes.new(32, 5))
      sealing.sequence_number_for_spec = UInt64::MAX
      layer.write_protection = sealing
      expect_alert(TLS::AlertDescription::InternalError, /\Athe sequence number would wrap\z/) do
        layer.write_application_data("one too many".to_slice)
      end
      layer.gathered_bytesize.should eq(0)
      output.size.should eq(0)
      sealing.sequence_number.should eq(UInt64::MAX)

      # A record sealed at 2^64 - 1 under the same key, as a peer that wraps would send it.
      key, iv = TLS::KeySchedule.traffic_key_and_iv(SUITE.hash_algorithm, Bytes.new(32, 5), 16)
      nonce = iv.dup
      8.times { |index| nonce[-1 - index] ^= 0xFF_u8 }
      inner = "wrapped".to_slice + Bytes[TLS::ContentType::ApplicationData.value]
      header = Bytes[23, 3, 3, 0, (inner.size + 16).to_u8]
      opening = TLS::RecordProtection.new(SUITE, Bytes.new(32, 5))
      opening.sequence_number_for_spec = UInt64::MAX
      expect_alert(TLS::AlertDescription::InternalError, /\Athe sequence number would wrap\z/) do
        opening.open(header, Beryl::Crypto::V1::AESGCM.new(key).encrypt(inner, nonce: nonce, associated_data: header))
      end
    end
  end

  context "compatibility change_cipher_spec of exactly the byte 0x01 (§5, Appendix D.4)" do
    it "skips a 1-byte change_cipher_spec of 0x01" do
      message = Bytes[1, 0, 0, 1, 9]
      bytes = plaintext_record(TLS::ContentType::ChangeCipherSpec, Bytes[1]) + plaintext_record(TLS::ContentType::Handshake, message)
      layer_reading(bytes).read_handshake_message.should eq(message)
    end

    it "refuses a change_cipher_spec of 0 bytes, of 2 bytes, or of the byte 0x02 (unexpected_message)" do
      [Bytes.empty, Bytes[1, 1], Bytes[2]].each do |body|
        expect_alert(TLS::AlertDescription::UnexpectedMessage, /\Aan unexpected change_cipher_spec record\z/) do
          layer_reading(plaintext_record(TLS::ContentType::ChangeCipherSpec, body)).read_handshake_message
        end
      end
    end
  end

  context "alert record of exactly 2 bytes (§6)" do
    it "reads a 2-byte alert" do
      error = expect_raises(TLS::PeerAlert, /\Athe peer sent the alert HandshakeFailure\z/) do
        layer_reading(plaintext_record(TLS::ContentType::Alert, Bytes[2, 40])).read_handshake_message
      end
      error.alert_description.should eq(TLS::AlertDescription::HandshakeFailure)
    end

    it "refuses a 1-byte and a 3-byte alert (decode_error)" do
      expect_alert(TLS::AlertDescription::DecodeError, /\Aan alert of 1 bytes\z/) do
        layer_reading(plaintext_record(TLS::ContentType::Alert, Bytes[2])).read_handshake_message
      end
      expect_alert(TLS::AlertDescription::DecodeError, /\Aan alert of 3 bytes\z/) do
        layer_reading(plaintext_record(TLS::ContentType::Alert, Bytes[2, 40, 0])).read_handshake_message
      end
    end
  end

  context "outgoing record size from the peer's record_size_limit (RFC 8449 §4)" do
    it "gives limit - 1 bytes of content up to 2^14, and 2^14 above or with no limit" do
      {64 => 63, 16_385 => 16_384, 16_386 => 16_384, 65_535 => 16_384}.each do |peer_limit, fragment_bytesize|
        TLS::RecordLayer.largest_fragment_bytesize_within(peer_limit).should eq(fragment_bytesize)
      end
      TLS::RecordLayer.largest_fragment_bytesize_within(nil).should eq(16_384)
    end
  end
end
