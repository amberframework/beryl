require "./cipher_timing_spec"

# TEMPORARY, for the investigation of the ChaCha20 timing failures on AMD
# EPYC 7763 runners (draft pull request labeled investigation). Not for
# merging.
#
#     crystal build --release spec/constant_time/chacha20_investigation_spec.cr -o investigation
#     taskset -c 1 ./investigation --tag chacha20_investigation
#
# Each variant times ChaCha20StreamCipher.xor_keystream on 64 bytes, as the
# CI check does, and changes one thing about how the two classes' keys are
# laid out. BERYL_INVESTIGATION_MEASUREMENTS lists the sample sizes per
# class (comma-separated); every variant runs at each size.
class TimingLeakMeasurement
  # Means and signed t of the uncut data of the last run.
  def summary_of_last_run : String
    first = @statistics_of_first_class[0]
    second = @statistics_of_second_class[0]
    "uncut mean first class #{first.mean.round(3)} ns, second class #{second.mean.round(3)} ns, " \
    "signed uncut t #{welch_t(first, second).round(2)}"
  end
end

module ChaCha20Investigation
  BATCH_SIZE = TimingLeakMeasurement::BATCH_SIZE

  def self.list_of_sample_sizes : Array(Int32)
    (ENV["BERYL_INVESTIGATION_MEASUREMENTS"]? || "1000000").split(",").map(&.to_i)
  end

  def self.repetition_count : Int32
    (ENV["BERYL_INVESTIGATION_REPETITIONS"]? || "2").to_i
  end

  # Random fill, then the first class's slots overwritten: the CI layout.
  # The first class's slots are written twice, the second's once.
  def self.fill_twice_for_first_class(storage : Bytes, list_of_classes : Array(Bool), generator : Random::PCG32,
                                      fixed_value : Bytes?) : Nil
    generator.random_bytes(storage)
    list_of_classes.each_with_index do |is_second_class, slot|
      next if is_second_class
      slot_bytes = HmacTimingCheck.slot_of(storage, slot, 32)
      if fixed = fixed_value
        fixed.copy_to(slot_bytes)
      else
        generator.random_bytes(slot_bytes)
      end
    end
  end

  # Every slot written once by the same copy.
  def self.fill_once(storage : Bytes, random_source : Bytes, list_of_classes : Array(Bool), generator : Random::PCG32,
                     fixed_value : Bytes?) : Nil
    generator.random_bytes(random_source)
    list_of_classes.each_with_index do |is_second_class, slot|
      source = HmacTimingCheck.slot_of(random_source, slot, 32)
      if !is_second_class && (fixed = fixed_value)
        source = fixed
      end
      source.copy_to(HmacTimingCheck.slot_of(storage, slot, 32))
    end
  end

  def self.measure(name : String, sample_size : Int32, layout : Symbol, fixed_value : Bytes?, nonce_per_slot : Bool) : Nil
    generator = Random::PCG32.new(Random::Secure.rand(UInt64), 17_u64)
    measurement = TimingLeakMeasurement.new(sample_size, generator)
    list_of_keys = Bytes.new(BATCH_SIZE * 32)
    random_source = Bytes.new(list_of_keys.size)
    list_of_nonces = Bytes.new(BATCH_SIZE * 12)
    fixed_nonce = Random::Secure.random_bytes(12)
    BATCH_SIZE.times { |slot| fixed_nonce.copy_to(HmacTimingCheck.slot_of(list_of_nonces, slot, 12)) }
    message = Random::Secure.random_bytes(64)
    output = Bytes.new(64)

    fill_batch = ->(list_of_classes : Array(Bool)) do
      generator.random_bytes(list_of_nonces) if nonce_per_slot
      if layout == :twice
        fill_twice_for_first_class(list_of_keys, list_of_classes, generator, fixed_value)
      else
        fill_once(list_of_keys, random_source, list_of_classes, generator, fixed_value)
      end
      nil
    end
    prepare = ->(slot : Int32) { nil }
    measurement.run(fill_batch, prepare) do |slot|
      Beryl::Crypto::V1::ChaCha20StreamCipher.xor_keystream(HmacTimingCheck.slot_of(list_of_keys, slot, 32),
        HmacTimingCheck.slot_of(list_of_nonces, slot, 12), 1_u32, message, output)
    end

    STDOUT.puts "INVESTIGATION variant=#{name} n=#{sample_size} largest |t| per run = " \
                "#{measurement.list_of_absolute_t.map(&.round(2)).join(", ")}; #{measurement.summary_of_last_run}"
    STDOUT.flush
  end
end

if RequestedSpecTag.includes?("chacha20_investigation")
  describe "ChaCha20 timing investigation", tags: "chacha20_investigation" do
    it "measures each layout at each sample size" do
      zero_key = Bytes.new(32, 0_u8)
      fixed_random_key = Random::Secure.random_bytes(32)
      ChaCha20Investigation.list_of_sample_sizes.each do |sample_size|
        ChaCha20Investigation.repetition_count.times do
          # A: the CI check as it is (zero key written over random bytes).
          ChaCha20Investigation.measure("A-ci-zero-key-written-twice", sample_size, :twice, zero_key, false)
          # B: zero key, every slot written once.
          ChaCha20Investigation.measure("B-zero-key-written-once", sample_size, :once, zero_key, false)
          # C: a fixed random key, every slot written once.
          ChaCha20Investigation.measure("C-fixed-random-key-written-once", sample_size, :once, fixed_random_key, false)
          # D: zero key written once, a fresh nonce per slot for both classes.
          ChaCha20Investigation.measure("D-zero-key-once-nonce-per-slot", sample_size, :once, zero_key, true)
          # E: both classes random keys, first class written twice (A/A).
          ChaCha20Investigation.measure("E-both-random-first-written-twice", sample_size, :twice, nil, false)
          # F: both classes random keys, written once (A/A control).
          ChaCha20Investigation.measure("F-both-random-written-once", sample_size, :once, nil, false)
        end
      end
    end
  end
end
