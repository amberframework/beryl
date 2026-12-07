# TEMPORARY (investigation, draft pull request #75): experiments on the
# ChaCha20 timing effect seen on AMD EPYC 7763 runners. Not for merging.
#
# `scripts/investigation/patch_for_experiments.rb` makes the ChaCha20 example
# of `cipher_timing_spec.cr` call `ChaCha20Experiment.run_listed_variants`,
# so the experiments are built into the same spec binary as the CI check.
# BERYL_EXPERIMENT_VARIANTS lists the variants this process runs, in order;
# every variant shares the buffers allocated once per process.
class TimingLeakMeasurement
  # Means and signed t of the uncut data of the last run.
  def summary_of_last_run : String
    first = @statistics_of_first_class[0]
    second = @statistics_of_second_class[0]
    "uncut mean first class #{first.mean.round(3)} ns, second class #{second.mean.round(3)} ns, " \
    "signed uncut t #{welch_t(first, second).round(2)}"
  end
end

module ChaCha20Experiment
  BATCH_SIZE = TimingLeakMeasurement::BATCH_SIZE

  # Every buffer the variants use, allocated once per process.
  class Buffers
    getter list_of_keys = Bytes.new(BATCH_SIZE * 32)
    getter random_keys = Bytes.new(BATCH_SIZE * 32)
    getter list_of_nonces = Bytes.new(BATCH_SIZE * 12)
    getter list_of_samples = Bytes.new(BATCH_SIZE * 16)
    getter random_samples = Bytes.new(BATCH_SIZE * 16)
    getter list_of_messages = Bytes.new(BATCH_SIZE * 64)
    getter random_messages = Bytes.new(BATCH_SIZE * 64)
    getter nonce : Bytes = Random::Secure.random_bytes(12)
    getter message : Bytes = Random::Secure.random_bytes(64)
    getter fixed_message : Bytes = Random::Secure.random_bytes(64)
    getter output = Bytes.new(64)
    getter mask = Bytes.new(5)
    getter key_a : Bytes = Random::Secure.random_bytes(32)
    getter key_b : Bytes = Random::Secure.random_bytes(32)
    getter fixed_sample : Bytes = Random::Secure.random_bytes(16)
    getter zero_sample = Bytes.new(16, 0_u8)
    getter one_bit_key : Bytes
    getter all_ones_key = Bytes.new(32, 0xff_u8)
    getter zero_key = Bytes.new(32, 0_u8)

    def initialize
      @one_bit_key = Bytes.new(32, 0_u8)
      @one_bit_key[0] = 0x01_u8
    end
  end

  def self.run_listed_variants : Nil
    sample_size = HmacTimingCheck.measurements_per_class
    buffers = Buffers.new
    stack_marker = 0_u64
    STDOUT.puts "EXPERIMENT addresses: keys 0x#{buffers.list_of_keys.to_unsafe.address.to_s(16)}, " \
                "output 0x#{buffers.output.to_unsafe.address.to_s(16)}, mask 0x#{buffers.mask.to_unsafe.address.to_s(16)}, " \
                "nonce 0x#{buffers.nonce.to_unsafe.address.to_s(16)}, stack 0x#{pointerof(stack_marker).address.to_s(16)}"
    (ENV["BERYL_EXPERIMENT_VARIANTS"]? || "zero-key-repeated").split(",").each do |variant|
      measure(variant, sample_size, buffers)
    end
  end

  # Writes every slot once by the same copy: the first class's from
  # *fixed_value*, the second class's from *random_source*, refreshed.
  def self.fill_fixed_value(storage : Bytes, fixed_value : Bytes, random_source : Bytes,
                            list_of_classes : Array(Bool), generator : Random::PCG32) : Nil
    CipherTimingCheck.fill_fixed_value_against_random(storage, fixed_value, random_source, list_of_classes, generator)
  end

  # Writes every slot once by the same copy: *key_a* for the first class,
  # *key_b* for the second.
  def self.fill_two_fixed_values(storage : Bytes, key_a : Bytes, key_b : Bytes, list_of_classes : Array(Bool)) : Nil
    list_of_classes.each_with_index do |is_second_class, slot|
      (is_second_class ? key_b : key_a).copy_to(HmacTimingCheck.slot_of(storage, slot, key_a.size))
    end
  end

  def self.measure(variant : String, sample_size : Int32, buffers : Buffers) : Nil
    generator = Random::PCG32.new(Random::Secure.rand(UInt64), 17_u64)
    measurement = TimingLeakMeasurement.new(sample_size, generator)
    keys = buffers.list_of_keys
    nonce = buffers.nonce
    message = buffers.message
    output = buffers.output
    no_preparation = ->(slot : Int32) { nil }

    case variant
    when "zero-key-repeated"
      # The CI check as it was: all-zero key against random keys, one nonce.
      fill = ->(list_of_classes : Array(Bool)) do
        CipherTimingCheck.fill_fixed_against_random(keys, 32, list_of_classes, generator, 0_u8)
      end
      measurement.run(fill, no_preparation) do |slot|
        Beryl::Crypto::V1::ChaCha20StreamCipher.xor_keystream(HmacTimingCheck.slot_of(keys, slot, 32), nonce, 1_u32, message, output)
      end
    when "zero-key-repeated-output-refilled"
      # As above, the output buffer refilled with random bytes before every
      # call (untimed, the same for both classes).
      fill = ->(list_of_classes : Array(Bool)) do
        CipherTimingCheck.fill_fixed_against_random(keys, 32, list_of_classes, generator, 0_u8)
      end
      refill = ->(slot : Int32) do
        generator.random_bytes(output)
        nil
      end
      measurement.run(fill, refill) do |slot|
        Beryl::Crypto::V1::ChaCha20StreamCipher.xor_keystream(HmacTimingCheck.slot_of(keys, slot, 32), nonce, 1_u32, message, output)
      end
    when "one-bit-key-repeated", "all-ones-key-repeated", "fixed-random-key-repeated"
      fixed_key = case variant
                  when "one-bit-key-repeated"  then buffers.one_bit_key
                  when "all-ones-key-repeated" then buffers.all_ones_key
                  else                              buffers.key_a
                  end
      fill = ->(list_of_classes : Array(Bool)) do
        fill_fixed_value(keys, fixed_key, buffers.random_keys, list_of_classes, generator)
      end
      measurement.run(fill, no_preparation) do |slot|
        Beryl::Crypto::V1::ChaCha20StreamCipher.xor_keystream(HmacTimingCheck.slot_of(keys, slot, 32), nonce, 1_u32, message, output)
      end
    when "key-a-against-key-b-repeated"
      fill = ->(list_of_classes : Array(Bool)) do
        fill_two_fixed_values(keys, buffers.key_a, buffers.key_b, list_of_classes)
      end
      measurement.run(fill, no_preparation) do |slot|
        Beryl::Crypto::V1::ChaCha20StreamCipher.xor_keystream(HmacTimingCheck.slot_of(keys, slot, 32), nonce, 1_u32, message, output)
      end
    when "header-protection-repeated-sample", "header-protection-zero-sample"
      # QUIC header protection (RFC 9001 5.4.4): one secret key; the counter
      # and nonce come from the 16-byte sample; five zero bytes in place.
      # First class: one repeated sample; second class: fresh random samples.
      fixed_sample = variant == "header-protection-zero-sample" ? buffers.zero_sample : buffers.fixed_sample
      key = buffers.key_a
      mask = buffers.mask
      samples = buffers.list_of_samples
      fill = ->(list_of_classes : Array(Bool)) do
        fill_fixed_value(samples, fixed_sample, buffers.random_samples, list_of_classes, generator)
      end
      measurement.run(fill, no_preparation) do |slot|
        sample = HmacTimingCheck.slot_of(samples, slot, 16)
        mask.fill(0_u8)
        counter = IO::ByteFormat::LittleEndian.decode(UInt32, sample[0, 4])
        Beryl::Crypto::V1::ChaCha20StreamCipher.xor_keystream(key, sample[4, 12], counter, mask, mask)
      end
    when "fixed-random-key-nonce-per-slot"
      nonces = buffers.list_of_nonces
      fill = ->(list_of_classes : Array(Bool)) do
        generator.random_bytes(nonces)
        fill_fixed_value(keys, buffers.key_a, buffers.random_keys, list_of_classes, generator)
      end
      measurement.run(fill, no_preparation) do |slot|
        Beryl::Crypto::V1::ChaCha20StreamCipher.xor_keystream(HmacTimingCheck.slot_of(keys, slot, 32),
          HmacTimingCheck.slot_of(nonces, slot, 12), 1_u32, message, output)
      end
    when "fixed-message-nonce-per-slot"
      nonces = buffers.list_of_nonces
      messages = buffers.list_of_messages
      key = buffers.key_a
      fill = ->(list_of_classes : Array(Bool)) do
        generator.random_bytes(nonces)
        fill_fixed_value(messages, buffers.fixed_message, buffers.random_messages, list_of_classes, generator)
      end
      measurement.run(fill, no_preparation) do |slot|
        Beryl::Crypto::V1::ChaCha20StreamCipher.xor_keystream(key, HmacTimingCheck.slot_of(nonces, slot, 12), 1_u32,
          HmacTimingCheck.slot_of(messages, slot, 64), output)
      end
    else
      raise ArgumentError.new("unknown variant #{variant}")
    end

    STDOUT.puts "EXPERIMENT variant=#{variant} n=#{sample_size} largest |t| per run = " \
                "#{measurement.list_of_absolute_t.map(&.round(2)).join(", ")}; " \
                "#{measurement.shows_no_leak? ? "pass" : "FAIL"}; #{measurement.summary_of_last_run}"
    STDOUT.flush
  end
end
