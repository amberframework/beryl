# TEMPORARY (investigation): rewrites the ChaCha20 example of
# cipher_timing_spec.cr in one of two shapes whose inputs come from the
# environment (spec/constant_time/chacha20_experiment.cr), so one binary
# runs the zero-key control and the experiments with the same code.
#
#     ruby scripts/investigation/patch_for_experiments.rb key|general
#
# key: the CI example with its key layout read from BERYL_FIRST_KEY and
#   BERYL_SECOND_KEY (hex, "fixed-random" or "random"), and the output
#   refilled with random bytes before each call when BERYL_REFILL_OUTPUT=1.
# general: key and 16-byte sample (block counter, then nonce) per slot,
#   each class's from the environment; BERYL_INPUT_BYTESIZE bytes, in place
#   on a zeroed mask when 5 (the QUIC header-protection shape).
path = "spec/constant_time/cipher_timing_spec.cr"
source = File.read(path)
source = source.sub("require \"./hmac_timing_spec\"\n", "require \"./hmac_timing_spec\"\nrequire \"./chacha20_experiment\"\n")
report = "      HmacTimingCheck.report(\"ChaCha20 of 64 bytes, all-zero key against random keys\", measurement)\n"
abort "report not found" unless source.scan(report).size == 1
new_report = '      STDOUT.puts "EXPERIMENT #{ExperimentInput.label} largest |t| per run = #{measurement.list_of_absolute_t.map(&.round(2)).join(", ")}; #{measurement.shows_no_leak? ? "pass" : "FAIL"}; #{measurement.summary_of_last_run}"' + "\n"
case ARGV[0]
when "key"
  output_line = "      output = Bytes.new(CipherTimingCheck::MESSAGE_BYTESIZE)\n\n      fill_batch"
  abort "output not found" unless source.scan(output_line).size == 1
  source = source.sub(output_line, "      output = Bytes.new(CipherTimingCheck::MESSAGE_BYTESIZE)\n" \
                                   "      first_key = ExperimentInput.bytes(\"BERYL_FIRST_KEY\", 32, \"00\" * 32)\n" \
                                   "      second_key = ExperimentInput.bytes(\"BERYL_SECOND_KEY\", 32, nil)\n" \
                                   "      random_keys = Bytes.new(list_of_keys.size)\n" \
                                   "      refills_output = ENV[\"BERYL_REFILL_OUTPUT\"]? == \"1\"\n\n      fill_batch")
  fill = "        CipherTimingCheck.fill_fixed_against_random(list_of_keys, 32, list_of_classes, generator, 0_u8)\n"
  abort "fill not found" unless source.scan(fill).size == 1
  source = source.sub(fill, "        ExperimentInput.fill(list_of_keys, 32, first_key, second_key, random_keys, list_of_classes, generator)\n")
  prepare = "      prepare = ->(slot : Int32) { nil }\n      measurement.run(fill_batch, prepare) do |slot|\n        Beryl::Crypto::V1::ChaCha20StreamCipher.xor_keystream(HmacTimingCheck.slot_of(list_of_keys, slot, 32), nonce"
  abort "prepare not found" unless source.scan(prepare).size == 1
  source = source.sub(prepare, prepare.sub("      prepare = ->(slot : Int32) { nil }\n",
    "      prepare = refills_output ? ->(slot : Int32) { generator.random_bytes(output); nil } : ->(slot : Int32) { nil }\n"))
when "general"
  start_marker = "    it \"ChaCha20 takes the same time under an all-zero key and under random keys\" do\n"
  first = source.index(start_marker) or abort "start not found"
  last = source.index(report, first) or abort "report not found"
  body = <<-CR
      measurement, generator = CipherTimingCheck.new_measurement(17_u64)
      list_of_keys = Bytes.new(CipherTimingCheck::BATCH_SIZE * 32)
      list_of_samples = Bytes.new(CipherTimingCheck::BATCH_SIZE * 16)
      random_keys = Bytes.new(list_of_keys.size)
      random_samples = Bytes.new(list_of_samples.size)
      first_key = ExperimentInput.bytes("BERYL_FIRST_KEY", 32, "00" * 32)
      second_key = ENV["BERYL_SECOND_KEY"]? == "same" ? first_key : ExperimentInput.bytes("BERYL_SECOND_KEY", 32, nil)
      default_sample = "01000000" + Random::Secure.random_bytes(12).hexstring
      first_sample = ExperimentInput.bytes("BERYL_FIRST_SAMPLE", 16, default_sample)
      second_sample = ExperimentInput.bytes("BERYL_SECOND_SAMPLE", 16, ENV.has_key?("BERYL_FIRST_SAMPLE") ? nil : default_sample)
      input_bytesize = (ENV["BERYL_INPUT_BYTESIZE"]? || "64").to_i
      message = Random::Secure.random_bytes(input_bytesize)
      output = Bytes.new(input_bytesize)
      is_in_place = input_bytesize == 5

      fill_batch = ->(list_of_classes : Array(Bool)) do
        ExperimentInput.fill(list_of_keys, 32, first_key, second_key, random_keys, list_of_classes, generator)
        ExperimentInput.fill(list_of_samples, 16, first_sample, second_sample, random_samples, list_of_classes, generator)
      end
      prepare = ->(slot : Int32) { nil }
      measurement.run(fill_batch, prepare) do |slot|
        sample = HmacTimingCheck.slot_of(list_of_samples, slot, 16)
        counter = IO::ByteFormat::LittleEndian.decode(UInt32, sample[0, 4])
        if is_in_place
          output.fill(0_u8)
          Beryl::Crypto::V1::ChaCha20StreamCipher.xor_keystream(HmacTimingCheck.slot_of(list_of_keys, slot, 32), sample[4, 12], counter, output, output)
        else
          Beryl::Crypto::V1::ChaCha20StreamCipher.xor_keystream(HmacTimingCheck.slot_of(list_of_keys, slot, 32), sample[4, 12], counter, message, output)
        end
      end

  CR
  source[first...last] = start_marker + body
else
  abort "usage: key|general"
end
source = source.sub(report, new_report)
File.write(path, source)
