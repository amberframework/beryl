require "../../spec_helper"

# NIST CAVP SHA-3 Validation System (SHA3VS) byte-oriented vectors for
# SHA3-224, SHA3-256, SHA3-384 and SHA3-512, and the SHAKE vectors (SHAKEVS)
# for SHAKE128 and SHAKE256: short and long messages, Monte Carlo, and
# variable output.
private LIST_OF_SHA3_ALGORITHMS = [
  {"SHA3-224", "SHA3_224", -> { Beryl::Crypto::V1::SHA3_224.new.as(Beryl::Crypto::V1::SecureHash3Function) }},
  {"SHA3-256", "SHA3_256", -> { Beryl::Crypto::V1::SHA3_256.new.as(Beryl::Crypto::V1::SecureHash3Function) }},
  {"SHA3-384", "SHA3_384", -> { Beryl::Crypto::V1::SHA3_384.new.as(Beryl::Crypto::V1::SecureHash3Function) }},
  {"SHA3-512", "SHA3_512", -> { Beryl::Crypto::V1::SHA3_512.new.as(Beryl::Crypto::V1::SecureHash3Function) }},
]

private LIST_OF_SHAKE_ALGORITHMS = [
  {"SHAKE128", "SHAKE128", -> { Beryl::Crypto::V1::SHAKE128.new.as(Beryl::Crypto::V1::ExtendableOutputFunction) }},
  {"SHAKE256", "SHAKE256", -> { Beryl::Crypto::V1::SHAKE256.new.as(Beryl::Crypto::V1::ExtendableOutputFunction) }},
]

# SHA3VS §6.2.3 and SHAKEVS §6.2.3: one hundred checkpoints of one thousand
# chained calls each.
private MONTE_CARLO_CHECKPOINT_COUNT     =  100
private MONTE_CARLO_CALLS_PER_CHECKPOINT = 1000

# SHAKEVS §6.2.3: the Monte Carlo message is the first 128 bits of the last
# output.
private SHAKE_MONTE_CARLO_MESSAGE_BYTESIZE = 16

# Returns the message of a ShortMsg or LongMsg record, which prints a
# zero-length message as "00".
private def cavp_message(record : CavpResponseFile::Record) : Bytes
  message_bit_size = record["Len"].to_i
  message = message_bit_size == 0 ? Bytes.empty : record["Msg"].hexbytes
  message.size.should eq(message_bit_size // 8)
  message
end

describe "NIST CAVP SHA-3 byte-oriented vectors" do
  LIST_OF_SHA3_ALGORITHMS.each do |standard_name, file_name_prefix, build_hash|
    {"ShortMsg", "LongMsg"}.each do |kind|
      it "#{standard_name} passes every case of #{file_name_prefix}#{kind}.rsp" do
        list_of_records = CavpResponseFile.parse(VectorFile.read("nist-cavp/sha3/#{file_name_prefix}#{kind}.rsp"))
        list_of_records.should_not be_empty

        list_of_records.each do |record|
          digest = build_hash.call.update(cavp_message(record)).final
          if digest.hexstring != record["MD"]
            fail "#{file_name_prefix}#{kind}.rsp Len = #{record["Len"]}: got #{digest.hexstring}, expected #{record["MD"]}"
          end
          VectorCaseCount.record(standard_name, "CAVP")
        end
      end
    end

    it "#{standard_name} passes every checkpoint of #{file_name_prefix}Monte.rsp" do
      list_of_records = CavpResponseFile.parse(VectorFile.read("nist-cavp/sha3/#{file_name_prefix}Monte.rsp"))
      digest = list_of_records.first["Seed"].hexbytes
      list_of_checkpoints = list_of_records.select(&.has_key?("COUNT"))
      list_of_checkpoints.size.should eq(MONTE_CARLO_CHECKPOINT_COUNT)

      hash = build_hash.call
      list_of_checkpoints.each do |checkpoint|
        # SHA3VS §6.2.3: each digest is the hash of the one before.
        MONTE_CARLO_CALLS_PER_CHECKPOINT.times do
          hash.reset
          digest = hash.update(digest).final
        end
        if digest.hexstring != checkpoint["MD"]
          fail "#{file_name_prefix}Monte.rsp COUNT = #{checkpoint["COUNT"]}: got #{digest.hexstring}, expected #{checkpoint["MD"]}"
        end
        VectorCaseCount.record(standard_name, "CAVP")
      end
    end
  end

  LIST_OF_SHAKE_ALGORITHMS.each do |standard_name, file_name_prefix, build_function|
    {"ShortMsg", "LongMsg"}.each do |kind|
      it "#{standard_name} passes every case of #{file_name_prefix}#{kind}.rsp" do
        list_of_records = CavpResponseFile.parse(VectorFile.read("nist-cavp/sha3/#{file_name_prefix}#{kind}.rsp"))
        list_of_records.should_not be_empty

        list_of_records.each do |record|
          expected = record["Output"]
          output = build_function.call.update(cavp_message(record)).squeeze(record["Outputlen"].to_i // 8)
          if output.hexstring != expected
            fail "#{file_name_prefix}#{kind}.rsp Len = #{record["Len"]}: got #{output.hexstring}, expected #{expected}"
          end
          VectorCaseCount.record(standard_name, "CAVP")
        end
      end
    end

    it "#{standard_name} passes every case of #{file_name_prefix}VariableOut.rsp, reading the output in two parts" do
      list_of_records = CavpResponseFile.parse(VectorFile.read("nist-cavp/sha3/#{file_name_prefix}VariableOut.rsp"))
      list_of_records = list_of_records.select(&.has_key?("COUNT"))
      list_of_records.should_not be_empty

      list_of_records.each do |record|
        output_bit_size = record["Outputlen"].to_i
        (output_bit_size % 8).should eq(0)
        output_bytesize = output_bit_size // 8
        function = build_function.call.update(record["Msg"].hexbytes)
        first_part_bytesize = output_bytesize // 3
        output = function.squeeze(first_part_bytesize) + function.squeeze(output_bytesize - first_part_bytesize)
        if output.hexstring != record["Output"]
          fail "#{file_name_prefix}VariableOut.rsp COUNT = #{record["COUNT"]}: got #{output.hexstring}, expected #{record["Output"]}"
        end
        VectorCaseCount.record(standard_name, "CAVP")
      end
    end

    it "#{standard_name} passes every checkpoint of #{file_name_prefix}Monte.rsp" do
      list_of_records = CavpResponseFile.parse(VectorFile.read("nist-cavp/sha3/#{file_name_prefix}Monte.rsp"))
      first_record = list_of_records.first
      minimum_output_bytesize = first_record["Minimum Output Length (bits)"].to_i // 8
      maximum_output_bytesize = first_record["Maximum Output Length (bits)"].to_i // 8
      output_range = maximum_output_bytesize - minimum_output_bytesize + 1
      list_of_checkpoints = list_of_records.select(&.has_key?("COUNT"))
      list_of_checkpoints.size.should eq(MONTE_CARLO_CHECKPOINT_COUNT)

      output = first_record["Msg"].hexbytes
      output_bytesize = maximum_output_bytesize
      list_of_checkpoints.each do |checkpoint|
        MONTE_CARLO_CALLS_PER_CHECKPOINT.times do
          # SHAKEVS §6.2.3: the first 128 bits of the last output, padded
          # with zeros when the output is shorter, give the next output; its
          # last 16 bits choose the length after that.
          message = Bytes.new(SHAKE_MONTE_CARLO_MESSAGE_BYTESIZE)
          output[0, Math.min(output.size, SHAKE_MONTE_CARLO_MESSAGE_BYTESIZE)].copy_to(message)
          output = build_function.call.update(message).squeeze(output_bytesize)
          last_sixteen_bits = (output[output.size - 2].to_i << 8) | output[output.size - 1].to_i
          output_bytesize = minimum_output_bytesize + last_sixteen_bits % output_range
        end
        if output.hexstring != checkpoint["Output"]
          fail "#{file_name_prefix}Monte.rsp COUNT = #{checkpoint["COUNT"]}: got #{output.hexstring}, expected #{checkpoint["Output"]}"
        end
        VectorCaseCount.record(standard_name, "CAVP")
      end
    end
  end
end
