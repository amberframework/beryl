require "./hmac_timing_spec"

# Constant-time check of the steps of ML-DSA signing that compute on the
# private key, by timing (see `TimingLeakMeasurement`).
#
#     crystal-alpha spec --release --tag constant_time spec/constant_time/signature_timing_spec.cr
#
# A whole signature cannot be timed this way: the number of attempts it
# takes differs from one signature to the next, by design, and tells about
# the message and the randomness (FIPS 204 §3.6.1, footnote 3). So the checks
# time the arithmetic of one attempt, with the sizes of ML-DSA-87, on an
# all-zero secret against random secrets:
#   - the response: NTT(s₁), ĉ ∘ ŝ₁, the inverse transform, adding the mask
#     y, reducing, and the scan for a coefficient at or past γ₁ − β, also
#     on one fixed random s₁ against random ones (on AMD EPYC 7763 the
#     all-zero s₁ alone runs slower, an input no key has;
#     docs/crypto/module-lattice-signatures.md, "Timing on AMD EPYC 7763");
#   - the rounding: Decompose of every coefficient of w;
#   - the scan of the low parts for one at or past γ₂ − β;
#   - packing s₁ (the private key's encoding) and the mask's unpacking;
#   - the challenge sampler in its fixed-work form, on one fixed c̃ against
#     random ones: the challenge of a rejected attempt is secret;
#   - the hint bits and their count, on all-zero inputs against random ones.
#
# Verification runs on the public key, the signature and the message alone
# and returns early on a malformed signature, so it has no check here.
#
# 20,000 measurements per class by default
# (BERYL_SIGNATURE_CONSTANT_TIME_MEASUREMENTS overrides it): one response
# step takes about as long as ten X25519 multiplications.
module SignatureTimingCheck
  alias Ring = Beryl::Crypto::V1::ModuleLatticeDigitalSignature::PolynomialRing

  DEFAULT_MEASUREMENTS_PER_CLASS = 20_000
  BATCH_SIZE                     = TimingLeakMeasurement::BATCH_SIZE
  PARAMETERS                     = Beryl::Crypto::V1::ModuleLatticeDigitalSignature::ML_DSA_87
  N                              = Beryl::Crypto::V1::ModuleLatticeDigitalSignature::PolynomialRing::COEFFICIENT_COUNT

  def self.measurements_per_class : Int32
    ENV["BERYL_SIGNATURE_CONSTANT_TIME_MEASUREMENTS"]?.try(&.to_i) || DEFAULT_MEASUREMENTS_PER_CLASS
  end

  def self.new_measurement(stream : UInt64) : {TimingLeakMeasurement, Random::PCG32}
    TimingLeakMeasurement.for_stream(measurements_per_class, stream)
  end

  # The coefficients of slot *slot* in *storage*, *count* to a slot.
  def self.slot_of(storage : Slice(Int32), slot : Int32, count : Int32) : Slice(Int32)
    storage[slot * count, count]
  end

  # Fills each slot of *storage* with zeros for the first class and with
  # values drawn from *range* for the second. Both classes are written by
  # the same loop, drawing a value for each coefficient and masking it: a
  # block fill for the zeros (which a processor may do with a cache-line
  # zeroing instruction) would leave the memory of one class in another
  # cache state than the other's, and the timed code would show that.
  def self.fill(storage : Slice(Int32), count : Int32, list_of_classes : Array(Bool), generator : Random::PCG32, range : Range(Int32, Int32)) : Nil
    list_of_classes.each_with_index do |is_second_class, slot|
      target = slot_of(storage, slot, count)
      mask = is_second_class ? -1 : 0
      count.times { |index| target[index] = generator.rand(range) & mask }
    end
  end

  # Lays out each slot like `fill`, with the first class taking *fixed*
  # instead of zeros. A value is drawn for every coefficient of both classes
  # and the class picked by mask, so both write memory the same way.
  def self.fill_fixed_against_random(storage : Slice(Int32), count : Int32, list_of_classes : Array(Bool), generator : Random::PCG32,
                                     range : Range(Int32, Int32), fixed : Slice(Int32)) : Nil
    list_of_classes.each_with_index do |is_second_class, slot|
      target = slot_of(storage, slot, count)
      mask = is_second_class ? -1 : 0
      count.times { |index| target[index] = (generator.rand(range) & mask) | (fixed[index] & ~mask) }
    end
  end

  # Times ML-DSA-87's response step: NTT(s₁), ĉ ∘ ŝ₁, the inverse
  # transform, adding the mask y, reducing and the scan for a coefficient at
  # or past γ₁ − β. The block lays out s₁ for each slot of a batch (it is
  # given the batch's storage, the coefficients per slot, the classes and
  # the check's generator).
  def self.measure_response(stream : UInt64, &fill_secrets : Slice(Int32), Int32, Array(Bool), Random::PCG32 -> Nil) : TimingLeakMeasurement
    measurement, generator = new_measurement(stream)
    parameters = PARAMETERS
    n = N
    count = parameters.column_count * n
    list_of_secrets = Slice(Int32).new(BATCH_SIZE * count)
    challenge = Slice(Int32).new(n, 0)
    Ring.sample_challenge(challenge.to_unsafe, measurement.replay.draw("challenge seed", 64, generator), parameters.challenge_weight)
    Ring.ntt(challenge.to_unsafe)
    mask = Slice(Int32).new(count) { generator.rand(-parameters.mask_range + 1..parameters.mask_range) }
    measurement.replay.note("mask y", "drawn from the seed after the challenge seed")
    secret_ntt = Slice(Int32).new(count, 0)
    response = Slice(Int32).new(count, 0)
    # The verdict of each scan is joined in with an OR: a branch on it
    # here would be a branch on the secret, inside the timed block.
    joined_verdicts = 0

    fill_batch = ->(list_of_classes : Array(Bool)) do
      fill_secrets.call(list_of_secrets, count, list_of_classes, generator)
      nil
    end
    prepare = ->(slot : Int32) { nil }
    Beryl::Crypto::DataIndependentTiming.run do
      measurement.run(fill_batch, prepare) do |slot|
        slot_of(list_of_secrets, slot, count).copy_to(secret_ntt)
        response.fill(0)
        parameters.column_count.times do |index|
          Ring.ntt(secret_ntt.to_unsafe + index * n)
          target = response.to_unsafe + index * n
          Ring.add_pointwise_product(target, challenge.to_unsafe, secret_ntt.to_unsafe + index * n)
          Ring.inverse_ntt(target)
          n.times { |position| target[position] = Ring.reduce(target[position] &+ mask[index * n + position]) }
        end
        joined_verdicts |= Ring.any_at_least?(response.to_unsafe, count, parameters.mask_range - parameters.beta).to_unsafe
      end
    end
    measurement
  end
end

if RequestedSpecTag.includes?("constant_time")
  describe "ML-DSA-87 signing arithmetic timing", tags: "constant_time" do
    it "computes the response z = y + c · s₁ and its norm scan in the same time for an all-zero s₁ as for random ones" do
      measurement = SignatureTimingCheck.measure_response(71_u64) do |list_of_secrets, count, list_of_classes, generator|
        SignatureTimingCheck.fill(list_of_secrets, count, list_of_classes, generator, -SignatureTimingCheck::PARAMETERS.eta..SignatureTimingCheck::PARAMETERS.eta)
      end

      HmacTimingCheck.report("ML-DSA-87 response step, all-zero s₁ against random s₁", measurement)
      measurement.shows_no_leak?.should be_true, measurement.replay.message
    end

    # The all-zero s₁ above is the input most likely to take a shortcut, but
    # no key has it. This one times the step under one s₁ drawn as a key's
    # is, the case an attacker meets.
    it "computes the response z = y + c · s₁ and its norm scan in the same time for one fixed random s₁ as for random ones" do
      eta = SignatureTimingCheck::PARAMETERS.eta
      fixed_secret = Slice(Int32).new(0)
      measurement = SignatureTimingCheck.measure_response(77_u64) do |list_of_secrets, count, list_of_classes, generator|
        fixed_secret = Slice(Int32).new(count) { generator.rand(-eta..eta) } if fixed_secret.empty?
        SignatureTimingCheck.fill_fixed_against_random(list_of_secrets, count, list_of_classes, generator, -eta..eta, fixed_secret)
      end

      HmacTimingCheck.report("ML-DSA-87 response step, one fixed random s₁ against random s₁", measurement)
      measurement.shows_no_leak?.should be_true, measurement.replay.message
    end

    it "decomposes w in the same time for an all-zero w as for random ones" do
      measurement, generator = SignatureTimingCheck.new_measurement(72_u64)
      parameters = SignatureTimingCheck::PARAMETERS
      count = parameters.row_count * SignatureTimingCheck::N
      list_of_commitments = Slice(Int32).new(SignatureTimingCheck::BATCH_SIZE * count)
      high_parts = Slice(Int32).new(count, 0)
      low_parts = Slice(Int32).new(count, 0)

      fill_batch = ->(list_of_classes : Array(Bool)) do
        SignatureTimingCheck.fill(list_of_commitments, count, list_of_classes, generator, 0..SignatureTimingCheck::Ring::Q - 1)
      end
      prepare = ->(slot : Int32) { nil }
      Beryl::Crypto::DataIndependentTiming.run do
        measurement.run(fill_batch, prepare) do |slot|
          commitment = SignatureTimingCheck.slot_of(list_of_commitments, slot, count)
          count.times do |index|
            high, low = SignatureTimingCheck::Ring.decompose(SignatureTimingCheck::Ring.canonical(commitment[index]), parameters.low_order_range)
            high_parts[index] = high
            low_parts[index] = low
          end
        end
      end

      HmacTimingCheck.report("ML-DSA-87 Decompose, all-zero w against random w", measurement)
      measurement.shows_no_leak?.should be_true, measurement.replay.message
    end

    it "scans low parts for one at or past γ₂ − β in the same time for all-zero values as for random ones" do
      measurement, generator = SignatureTimingCheck.new_measurement(76_u64)
      parameters = SignatureTimingCheck::PARAMETERS
      count = parameters.row_count * SignatureTimingCheck::N
      list_of_low_parts = Slice(Int32).new(SignatureTimingCheck::BATCH_SIZE * count)
      # Joined with an OR, as above: the scan of all-zero values never finds
      # one and the scan of random values nearly always does.
      joined_verdicts = 0

      fill_batch = ->(list_of_classes : Array(Bool)) do
        SignatureTimingCheck.fill(list_of_low_parts, count, list_of_classes, generator, -parameters.low_order_range..parameters.low_order_range)
      end
      prepare = ->(slot : Int32) { nil }
      Beryl::Crypto::DataIndependentTiming.run do
        measurement.run(fill_batch, prepare) do |slot|
          low_parts = SignatureTimingCheck.slot_of(list_of_low_parts, slot, count)
          joined_verdicts |= SignatureTimingCheck::Ring.any_at_least?(low_parts.to_unsafe, count, parameters.low_order_range - parameters.beta).to_unsafe
        end
      end

      HmacTimingCheck.report("ML-DSA-87 norm scan, all-zero low parts against random low parts", measurement)
      measurement.shows_no_leak?.should be_true, measurement.replay.message
    end

    it "packs s₁ and unpacks a mask in the same time for all-zero values as for random ones" do
      measurement, generator = SignatureTimingCheck.new_measurement(73_u64)
      parameters = SignatureTimingCheck::PARAMETERS
      n = SignatureTimingCheck::N
      list_of_secrets = Slice(Int32).new(SignatureTimingCheck::BATCH_SIZE * n)
      packed_secret = Bytes.new(32 * parameters.eta_bit_count)
      packed_mask = Bytes.new(32 * (parameters.mask_bit_count + 1))
      mask = Slice(Int32).new(n, 0)

      fill_batch = ->(list_of_classes : Array(Bool)) do
        SignatureTimingCheck.fill(list_of_secrets, n, list_of_classes, generator, -parameters.eta..parameters.eta)
      end
      prepare = ->(slot : Int32) { nil }
      Beryl::Crypto::DataIndependentTiming.run do
        measurement.run(fill_batch, prepare) do |slot|
          secret = SignatureTimingCheck.slot_of(list_of_secrets, slot, n)
          SignatureTimingCheck::Ring.pack(packed_secret, secret.to_unsafe, parameters.eta_bit_count, parameters.eta)
          # The same values, widened, stand in for a packed mask.
          SignatureTimingCheck::Ring.pack(packed_mask, secret.to_unsafe, parameters.mask_bit_count + 1, parameters.mask_range)
          SignatureTimingCheck::Ring.unpack_offset(mask.to_unsafe, packed_mask, parameters.mask_bit_count + 1, parameters.mask_range)
        end
      end

      HmacTimingCheck.report("ML-DSA-87 packing of s₁ and unpacking of a mask, all-zero against random", measurement)
      measurement.shows_no_leak?.should be_true, measurement.replay.message
    end

    it "samples the challenge in the same time for one fixed c̃ as for random ones" do
      measurement, generator = SignatureTimingCheck.new_measurement(74_u64)
      parameters = SignatureTimingCheck::PARAMETERS
      hash_size = parameters.challenge_hash_size
      fixed_hash = measurement.replay.draw("fixed hash", hash_size, generator)
      list_of_hashes = Bytes.new(SignatureTimingCheck::BATCH_SIZE * hash_size)
      challenge = Slice(Int32).new(SignatureTimingCheck::N, 0)

      fill_batch = ->(list_of_classes : Array(Bool)) do
        generator.random_bytes(list_of_hashes)
        list_of_classes.each_with_index do |is_second_class, slot|
          next if is_second_class
          fixed_hash.copy_to(HmacTimingCheck.slot_of(list_of_hashes, slot, hash_size))
        end
        nil
      end
      prepare = ->(slot : Int32) { nil }
      Beryl::Crypto::DataIndependentTiming.run do
        measurement.run(fill_batch, prepare) do |slot|
          SignatureTimingCheck::Ring.sample_challenge_in_constant_time(challenge.to_unsafe, HmacTimingCheck.slot_of(list_of_hashes, slot, hash_size), parameters.challenge_weight)
        end
      end

      HmacTimingCheck.report("ML-DSA-87 challenge sampler in fixed work, one c̃ against random c̃", measurement)
      measurement.shows_no_leak?.should be_true, measurement.replay.message
    end

    it "makes the hint in the same time for all-zero inputs as for random ones" do
      measurement, generator = SignatureTimingCheck.new_measurement(75_u64)
      parameters = SignatureTimingCheck::PARAMETERS
      count = parameters.row_count * SignatureTimingCheck::N
      low_order_range = parameters.low_order_range
      # Three vectors a slot: the low parts, the addend c · t₀ and the high parts.
      list_of_inputs = Slice(Int32).new(SignatureTimingCheck::BATCH_SIZE * 3 * count)
      hint = Slice(Int32).new(count, 0)
      weights = 0

      fill_batch = ->(list_of_classes : Array(Bool)) do
        SignatureTimingCheck.fill(list_of_inputs, 3 * count, list_of_classes, generator, -low_order_range..low_order_range)
      end
      prepare = ->(slot : Int32) { nil }
      Beryl::Crypto::DataIndependentTiming.run do
        measurement.run(fill_batch, prepare) do |slot|
          inputs = SignatureTimingCheck.slot_of(list_of_inputs, slot, 3 * count)
          weights &+= SignatureTimingCheck::Ring.make_hint(hint.to_unsafe, inputs.to_unsafe, inputs.to_unsafe + count, inputs.to_unsafe + 2 * count, count, low_order_range)
        end
      end

      HmacTimingCheck.report("ML-DSA-87 hint bits and their count, all-zero inputs against random inputs", measurement)
      measurement.shows_no_leak?.should be_true, measurement.replay.message
    end
  end
end
