require "../../spec_helper"

private alias TLS = Beryl::TLS

# Hands out the GREASE values a client draws.
private class GreaseDrawingHandshake < TLS::ClientHandshake
  def list_of_grease_values : Array(UInt16)
    grease_values
  end
end

# The GREASE values a client draws from *random_bytes*.
private def grease_values_from(random_bytes : Bytes) : Array(UInt16)
  randomness = TlsHarness::FixedRandomness.new
  randomness.list_of_byte_strings << random_bytes
  context = TLS::Context::Client.new
  context.randomness = randomness
  GreaseDrawingHandshake.new(TLS::RecordLayer.new(IO::Memory.new), context, "localhost").list_of_grease_values
end

private def expect_six_distinct_grease_values(random_bytes : Bytes) : Nil
  list_of_values = grease_values_from(random_bytes)
  list_of_values.uniq.size.should eq(6)
  list_of_values.each do |value|
    (value & 0x0F0F).should eq(0x0A0A)
    (value >> 8).should eq(value & 0xFF)
  end
end

describe Beryl::TLS::ClientHandshake do
  describe "#grease_values" do
    it "draws six distinct GREASE values from 16 equal random bytes, whatever the byte" do
      256.times { |byte| expect_six_distinct_grease_values(Bytes.new(16, byte.to_u8)) }
    end

    # With N distinct nibbles drawn, N + 1 among them, the values were once
    # drawn without end.
    (1..5).each do |count|
      it "draws six distinct GREASE values from random bytes holding #{count} distinct nibbles, #{count + 1} among them" do
        expect_six_distinct_grease_values(Bytes.new(16) { |index| (count + 1 - index % count).to_u8 })
      end
    end

    it "can draw each of the 16 GREASE values first" do
      list_of_first_values = (0..15).map { |byte| grease_values_from(Bytes.new(16, byte.to_u8)).first }
      list_of_first_values.uniq.size.should eq(16)
    end
  end
end
