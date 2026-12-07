require "./cipher_timing_spec"

# TEMPORARY, for the investigation of the ChaCha20 timing failures on AMD
# EPYC 7763 runners (draft pull request labeled investigation). Not for
# merging.
#
#     crystal build --release spec/constant_time/chacha20_investigation_spec.cr -o investigation
#     BERYL_INVESTIGATION_VARIANT=ci taskset -c 1 ./investigation --tag chacha20_investigation
#
# Times ChaCha20StreamCipher.xor_keystream on 64 bytes under one fixed
# nonce, exactly as the CI check does, with the keys laid out one of four
# ways (BERYL_INVESTIGATION_VARIANT):
#
# - ci: the CI check's layout (`fill_fixed_against_random`, all-zero key)
# - once: all-zero key, every slot written once by the same copy
#   (`fill_fixed_value_against_random`)
# - twice-random: random keys for both classes, the first class's slots
#   written a second time with fresh random bytes (an A/A test of the
#   CI layout's write order)
# - random: random keys for both classes, written once (A/A control)
class TimingLeakMeasurement
  # Means and signed t of the uncut data of the last run.
  def summary_of_last_run : String
    first = @statistics_of_first_class[0]
    second = @statistics_of_second_class[0]
    "uncut mean first class #{first.mean.round(3)} ns, second class #{second.mean.round(3)} ns, " \
    "signed uncut t #{welch_t(first, second).round(2)}"
  end
end

if RequestedSpecTag.includes?("chacha20_investigation")
  describe "ChaCha20 timing investigation", tags: "chacha20_investigation" do
    it "measures one key layout" do
      variant = ENV["BERYL_INVESTIGATION_VARIANT"]? || "ci"
      sample_size = (ENV["BERYL_INVESTIGATION_MEASUREMENTS"]? || "1000000").to_i
      generator = Random::PCG32.new(Random::Secure.rand(UInt64), 17_u64)
      measurement = TimingLeakMeasurement.new(sample_size, generator)
      list_of_keys = Bytes.new(CipherTimingCheck::BATCH_SIZE * 32)
      random_source = Bytes.new(list_of_keys.size)
      zero_key = Bytes.new(32, 0_u8)
      nonce = Random::Secure.random_bytes(12)
      message = Random::Secure.random_bytes(CipherTimingCheck::MESSAGE_BYTESIZE)
      output = Bytes.new(CipherTimingCheck::MESSAGE_BYTESIZE)

      fill_batch = ->(list_of_classes : Array(Bool)) do
        case variant
        when "once"
          CipherTimingCheck.fill_fixed_value_against_random(list_of_keys, zero_key, random_source, list_of_classes, generator)
        when "twice-random"
          generator.random_bytes(list_of_keys)
          list_of_classes.each_with_index do |is_second_class, slot|
            next if is_second_class
            generator.random_bytes(HmacTimingCheck.slot_of(list_of_keys, slot, 32))
          end
        when "random"
          generator.random_bytes(list_of_keys)
        else
          CipherTimingCheck.fill_fixed_against_random(list_of_keys, 32, list_of_classes, generator, 0_u8)
        end
        nil
      end
      prepare = ->(slot : Int32) { nil }
      measurement.run(fill_batch, prepare) do |slot|
        Beryl::Crypto::V1::ChaCha20StreamCipher.xor_keystream(HmacTimingCheck.slot_of(list_of_keys, slot, 32), nonce, 1_u32, message, output)
      end

      STDOUT.puts "INVESTIGATION variant=#{variant} n=#{sample_size} keys at 0x#{list_of_keys.to_unsafe.address.to_s(16)} " \
                  "largest |t| per run = #{measurement.list_of_absolute_t.map(&.round(2)).join(", ")}; #{measurement.summary_of_last_run}"
    end
  end
end
