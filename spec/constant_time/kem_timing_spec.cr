require "./hmac_timing_spec"
require "../support/mlkem_timing_check_helper"

# Constant-time check of ML-KEM-768 and ML-KEM-1024, by timing (see `TimingLeakMeasurement`).
#
#     crystal-alpha spec --release --tag constant_time spec/constant_time/kem_timing_spec.cr
#
# Decapsulation reads the secret ŝ and z and computes from the ciphertext a
# message, a re-encryption and a verdict that must stay secret. Four
# checks:
#   - one fixed ciphertext against fresh random ciphertexts (all of them
#     rejected implicitly);
#   - valid ciphertexts against the same ciphertexts with one bit flipped,
#     the check that the re-encryption comparison and the choice between K′
#     and J(z ‖ c) take one time whatever the verdict;
#   - a valid ciphertext against an invalid one that decrypts to the same
#     m′, a fixed-message end-to-end decapsulation measurement: G(m′ ‖ h)
#     and K-PKE.Encrypt run on identical inputs while K-PKE.Decrypt and
#     J(z ‖ c) still process the two distinct ciphertexts;
#   - key generation (K-PKE.KeyGen) under all-zero σ and z against random
#     σ and z, with ρ held fixed: ρ is public and the matrix sampler may take
#     longer for one ρ than another, as FIPS 203 allows.
#
# Each runs with the processor's Data Independent Timing mode on, as the
# library runs it. 100,000 measurements per class by default
# (BERYL_KEM_CONSTANT_TIME_MEASUREMENTS overrides it): a decapsulation
# takes about as long as an X25519 multiplication.
module KemTimingCheck
  DEFAULT_MEASUREMENTS_PER_CLASS = 100_000
  BATCH_SIZE                     = TimingLeakMeasurement::BATCH_SIZE
  VALID_CIPHERTEXT_POOL_SIZE     = 4_096

  def self.measurements_per_class : Int32
    ENV["BERYL_KEM_CONSTANT_TIME_MEASUREMENTS"]?.try(&.to_i) || DEFAULT_MEASUREMENTS_PER_CLASS
  end

  def self.new_measurement(stream : UInt64) : {TimingLeakMeasurement, Random::PCG32}
    TimingLeakMeasurement.for_stream(measurements_per_class, stream)
  end

  # The key the seeds d and z drawn from *generator* determine; d and z are
  # recorded for the replay line.
  def self.key_from_seed(kem : K.class, measurement : TimingLeakMeasurement, generator : Random::PCG32) forall K
    d = measurement.replay.draw("key seed d", K::SEED_SIZE, generator)
    z = measurement.replay.draw("key seed z", K::SEED_SIZE, generator)
    K::DecapsulationKey.from_seed(d, z)
  end
end

if RequestedSpecTag.includes?("constant_time")
  {% for kem, stream_offset in {Beryl::Crypto::V1::MLKEM768 => 0, Beryl::Crypto::V1::MLKEM1024 => 10} %}
    describe "#{{{ kem }}::PARAMETER_SET_NAME} timing", tags: "constant_time" do
      it "decapsulates a fixed ciphertext in the same time as random ciphertexts" do
        measurement, generator = KemTimingCheck.new_measurement(51_u64 + {{ stream_offset }})
        key = KemTimingCheck.key_from_seed({{ kem }}, measurement, generator)
        fixed_ciphertext = measurement.replay.draw("fixed ciphertext", {{ kem }}::CIPHERTEXT_SIZE, generator)
        list_of_ciphertexts = Bytes.new(KemTimingCheck::BATCH_SIZE * {{ kem }}::CIPHERTEXT_SIZE)

        fill_batch = ->(list_of_classes : Array(Bool)) do
          generator.random_bytes(list_of_ciphertexts)
          list_of_classes.each_with_index do |is_second_class, slot|
            next if is_second_class
            fixed_ciphertext.copy_to(HmacTimingCheck.slot_of(list_of_ciphertexts, slot, {{ kem }}::CIPHERTEXT_SIZE))
          end
          nil
        end
        prepare = ->(slot : Int32) { nil }
        Beryl::Crypto::DataIndependentTiming.run do
          measurement.run(fill_batch, prepare) do |slot|
            key.decapsulate(HmacTimingCheck.slot_of(list_of_ciphertexts, slot, {{ kem }}::CIPHERTEXT_SIZE))
          end
        end

        HmacTimingCheck.report("#{{{ kem }}::PARAMETER_SET_NAME} decapsulation, fixed ciphertext against random ciphertexts", measurement)
        measurement.shows_no_leak?.should be_true, measurement.replay.message
      end

      it "decapsulates valid ciphertexts in the same time as ciphertexts with one bit flipped" do
        measurement, generator = KemTimingCheck.new_measurement(52_u64 + {{ stream_offset }})
        key = KemTimingCheck.key_from_seed({{ kem }}, measurement, generator)
        # Each valid ciphertext encapsulates a message drawn from the seed.
        list_of_valid_ciphertexts = Array(Bytes).new(KemTimingCheck::VALID_CIPHERTEXT_POOL_SIZE) do
          message = Bytes.new({{ kem }}::SEED_SIZE)
          generator.random_bytes(message)
          key.encapsulation_key.encapsulate(message).ciphertext
        end
        list_of_ciphertexts = Bytes.new(KemTimingCheck::BATCH_SIZE * {{ kem }}::CIPHERTEXT_SIZE)

        fill_batch = ->(list_of_classes : Array(Bool)) do
          list_of_classes.each_with_index do |is_second_class, slot|
            ciphertext = HmacTimingCheck.slot_of(list_of_ciphertexts, slot, {{ kem }}::CIPHERTEXT_SIZE)
            list_of_valid_ciphertexts[generator.rand(KemTimingCheck::VALID_CIPHERTEXT_POOL_SIZE)].copy_to(ciphertext)
            flipped_bit = generator.rand(8 * {{ kem }}::CIPHERTEXT_SIZE)
            ciphertext[flipped_bit // 8] ^= (is_second_class ? 1_u8 : 0_u8) << (flipped_bit % 8)
          end
          nil
        end
        prepare = ->(slot : Int32) { nil }
        Beryl::Crypto::DataIndependentTiming.run do
          measurement.run(fill_batch, prepare) do |slot|
            key.decapsulate(HmacTimingCheck.slot_of(list_of_ciphertexts, slot, {{ kem }}::CIPHERTEXT_SIZE))
          end
        end

        HmacTimingCheck.report("#{{{ kem }}::PARAMETER_SET_NAME} decapsulation, valid against invalid ciphertexts", measurement)
        measurement.shows_no_leak?.should be_true, measurement.replay.message
      end

      it "decapsulates a valid ciphertext in the same time as an invalid one that decrypts to the same m′" do
        stream = 54_u64 + {{ stream_offset }}
        measurement, generator = KemTimingCheck.new_measurement(stream)
        key = KemTimingCheck.key_from_seed({{ kem }}, measurement, generator)
        # Flip bit 0 of byte 0 (the least significant bit of the first compressed
        # u coefficient) so the perturbation to w is tiny and K-PKE.Decrypt still
        # recovers the exact same m′. Both classes then run G(m′ ‖ h) and
        # K-PKE.Encrypt on identical inputs in a fixed-message end-to-end
        # decapsulation measurement (K-PKE.Decrypt and J(z ‖ c) still see the
        # distinct ciphertexts).
        message = Bytes.new({{ kem }}::SEED_SIZE)
        valid_ciphertext = Bytes.empty
        invalid_ciphertext = Bytes.empty
        found = false
        1_024.times do
          generator.random_bytes(message)
          valid_ciphertext = key.encapsulation_key.encapsulate(message).ciphertext
          unless key.decrypts_to_expected_message_for_timing_check?(valid_ciphertext, message)
            fail "#{{{ kem }}::PARAMETER_SET_NAME} valid ciphertext did not decrypt to its encapsulated message " \
                 "(BERYL_CONSTANT_TIME_SEED=#{TimingCheckReplay.seed_text}, stream #{stream})"
          end
          invalid_ciphertext = valid_ciphertext.dup
          invalid_ciphertext[0] ^= 1_u8
          if key.decrypts_to_expected_message_for_timing_check?(invalid_ciphertext, message)
            found = true
            break
          end
        end
        unless found
          fail "could not construct a fixed-m′ invalid ciphertext for #{{{ kem }}::PARAMETER_SET_NAME} within 1024 attempts " \
               "(BERYL_CONSTANT_TIME_SEED=#{TimingCheckReplay.seed_text}, stream #{stream})"
        end
        measurement.replay.note("message m′", message)
        measurement.replay.note("valid ciphertext", valid_ciphertext)
        measurement.replay.note("invalid ciphertext", invalid_ciphertext)
        key.decapsulate(valid_ciphertext).should_not eq(key.decapsulate(invalid_ciphertext))

        list_of_ciphertexts = Bytes.new(KemTimingCheck::BATCH_SIZE * {{ kem }}::CIPHERTEXT_SIZE)

        fill_batch = ->(list_of_classes : Array(Bool)) do
          list_of_classes.each_with_index do |is_second_class, slot|
            ciphertext = HmacTimingCheck.slot_of(list_of_ciphertexts, slot, {{ kem }}::CIPHERTEXT_SIZE)
            valid_ciphertext.copy_to(ciphertext)
            ciphertext[0] ^= is_second_class ? 1_u8 : 0_u8
          end
          nil
        end
        prepare = ->(slot : Int32) { nil }
        Beryl::Crypto::DataIndependentTiming.run do
          measurement.run(fill_batch, prepare) do |slot|
            key.decapsulate(HmacTimingCheck.slot_of(list_of_ciphertexts, slot, {{ kem }}::CIPHERTEXT_SIZE))
          end
        end

        HmacTimingCheck.report("#{{{ kem }}::PARAMETER_SET_NAME} decapsulation, valid against invalid with m′ fixed", measurement)
        measurement.shows_no_leak?.should be_true, measurement.replay.message
      end

      it "generates a key from all-zero σ and z in the same time as from random σ and z" do
        measurement, generator = KemTimingCheck.new_measurement(53_u64 + {{ stream_offset }})
        seed_bytesize = 2 * {{ kem }}::SEED_SIZE
        list_of_seeds = Bytes.new(KemTimingCheck::BATCH_SIZE * seed_bytesize)
        rho = measurement.replay.draw("rho", {{ kem }}::SEED_SIZE, generator)

        fill_batch = ->(list_of_classes : Array(Bool)) do
          generator.random_bytes(list_of_seeds)
          list_of_classes.each_with_index do |is_second_class, slot|
            next if is_second_class
            HmacTimingCheck.slot_of(list_of_seeds, slot, seed_bytesize).fill(0_u8)
          end
          nil
        end
        prepare = ->(slot : Int32) { nil }
        Beryl::Crypto::DataIndependentTiming.run do
          measurement.run(fill_batch, prepare) do |slot|
            seeds = HmacTimingCheck.slot_of(list_of_seeds, slot, seed_bytesize)
            {{ kem }}::DecapsulationKey.generate_from_expanded_seeds(rho, seeds[0, {{ kem }}::SEED_SIZE], seeds[{{ kem }}::SEED_SIZE, {{ kem }}::SEED_SIZE])
          end
        end

        HmacTimingCheck.report("#{{{ kem }}::PARAMETER_SET_NAME} key generation, all-zero σ and z against random σ and z", measurement)
        measurement.shows_no_leak?.should be_true, measurement.replay.message
      end
    end
  {% end %}
end
