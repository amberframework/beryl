require "./signature_timing_spec"

# Study-only examples (investigation branch): ML-DSA-87's response step
# under classes that tell a code path from a host effect, built into the
# same binary as CI's checks.
if RequestedSpecTag.includes?("constant_time")
  describe "Zen 3 study, ML-DSA-87 response step", tags: "constant_time" do
    it "study: sparse s₁ (one coefficient in eight kept) against random s₁" do
      eta = SignatureTimingCheck::PARAMETERS.eta
      measurement = SignatureTimingCheck.measure_response(78_u64) do |list_of_secrets, count, list_of_classes, generator|
        list_of_classes.each_with_index do |is_second_class, slot|
          target = SignatureTimingCheck.slot_of(list_of_secrets, slot, count)
          count.times do |index|
            drawn = generator.rand(-eta..eta)
            is_kept = is_second_class || generator.rand(8) == 0
            target[index] = is_kept ? drawn : 0
          end
        end
      end
      HmacTimingCheck.report("study: ML-DSA-87 response step, sparse s₁ against random s₁", measurement)
    end

    it "study: random s₁ against random s₁ (A/A)" do
      eta = SignatureTimingCheck::PARAMETERS.eta
      measurement = SignatureTimingCheck.measure_response(79_u64) do |list_of_secrets, count, list_of_classes, generator|
        list_of_classes.each_with_index do |is_second_class, slot|
          target = SignatureTimingCheck.slot_of(list_of_secrets, slot, count)
          count.times { |index| target[index] = generator.rand(-eta..eta) }
        end
      end
      HmacTimingCheck.report("study: ML-DSA-87 response step, random s₁ against random s₁", measurement)
    end
  end
end

# Round 4: where the 7763's all-zero s₁ effect lives.
module Zen3Study
  alias Ring = SignatureTimingCheck::Ring
  PARAMETERS = SignatureTimingCheck::PARAMETERS
  N          = SignatureTimingCheck::N
  COUNT      = PARAMETERS.column_count * N

  enum Part
    WholeStepScrubbed # NTT(s₁) through the scan, buffers overwritten with fresh random values before each call
    TransformOnly     # NTT(s₁) alone
    SigningPath       # ĉ ∘ ŝ₁, inverse NTT, + y, scan, with ŝ₁ = NTT(s₁) laid out untimed, as signing keeps it
  end

  # *fixed* nil: all-zero s₁ against random; otherwise that s₁ against random.
  def self.measure(stream : UInt64, part : Part, use_fixed_random : Bool) : TimingLeakMeasurement
    measurement, generator = SignatureTimingCheck.new_measurement(stream)
    eta = PARAMETERS.eta
    list_of_secrets = Slice(Int32).new(SignatureTimingCheck::BATCH_SIZE * COUNT)
    challenge = Slice(Int32).new(N, 0)
    Ring.sample_challenge(challenge.to_unsafe, measurement.replay.draw("challenge seed", 64, generator), PARAMETERS.challenge_weight)
    Ring.ntt(challenge.to_unsafe)
    mask = Slice(Int32).new(COUNT) { generator.rand(-PARAMETERS.mask_range + 1..PARAMETERS.mask_range) }
    fixed_secret = Slice(Int32).new(COUNT) { generator.rand(-eta..eta) }
    secret_ntt = Slice(Int32).new(COUNT, 0)
    response = Slice(Int32).new(COUNT, 0)
    scrub = Slice(Int32).new(2 * COUNT, 0)
    joined_verdicts = 0

    fill_batch = ->(list_of_classes : Array(Bool)) do
      if use_fixed_random
        SignatureTimingCheck.fill_fixed_against_random(list_of_secrets, COUNT, list_of_classes, generator, -eta..eta, fixed_secret)
      else
        SignatureTimingCheck.fill(list_of_secrets, COUNT, list_of_classes, generator, -eta..eta)
      end
      if part.signing_path?
        SignatureTimingCheck::BATCH_SIZE.times do |slot|
          secret = SignatureTimingCheck.slot_of(list_of_secrets, slot, COUNT)
          PARAMETERS.column_count.times { |index| Ring.ntt(secret.to_unsafe + index * N) }
        end
      end
      nil
    end
    prepare = ->(slot : Int32) do
      if part.whole_step_scrubbed?
        generator.rand(Int32::MAX) # same draws for both classes
        scrub.each_index { |index| scrub[index] = generator.rand(-8_380_416..8_380_416) }
        scrub[0, COUNT].copy_to(secret_ntt)
        scrub[COUNT, COUNT].copy_to(response)
      end
      nil
    end
    Beryl::Crypto::DataIndependentTiming.run do
      measurement.run(fill_batch, prepare) do |slot|
        case part
        when .transform_only?
          SignatureTimingCheck.slot_of(list_of_secrets, slot, COUNT).copy_to(secret_ntt)
          PARAMETERS.column_count.times { |index| Ring.ntt(secret_ntt.to_unsafe + index * N) }
        when .signing_path?
          secret = SignatureTimingCheck.slot_of(list_of_secrets, slot, COUNT)
          PARAMETERS.column_count.times do |index|
            target = response.to_unsafe + index * N
            N.times { |position| target[position] = 0 }
            Ring.add_pointwise_product(target, challenge.to_unsafe, secret.to_unsafe + index * N)
            Ring.inverse_ntt(target)
            N.times { |position| target[position] = Ring.reduce(target[position] &+ mask[index * N + position]) }
          end
          joined_verdicts |= Ring.any_at_least?(response.to_unsafe, COUNT, PARAMETERS.mask_range - PARAMETERS.beta).to_unsafe
        else
          SignatureTimingCheck.slot_of(list_of_secrets, slot, COUNT).copy_to(secret_ntt)
          response.fill(0)
          PARAMETERS.column_count.times do |index|
            Ring.ntt(secret_ntt.to_unsafe + index * N)
            target = response.to_unsafe + index * N
            Ring.add_pointwise_product(target, challenge.to_unsafe, secret_ntt.to_unsafe + index * N)
            Ring.inverse_ntt(target)
            N.times { |position| target[position] = Ring.reduce(target[position] &+ mask[index * N + position]) }
          end
          joined_verdicts |= Ring.any_at_least?(response.to_unsafe, COUNT, PARAMETERS.mask_range - PARAMETERS.beta).to_unsafe
        end
      end
    end
    measurement
  end
end

if RequestedSpecTag.includes?("constant_time")
  describe "Zen 3 study round 4", tags: "constant_time" do
    {% for entry in [{"WholeStepScrubbed", false, 81}, {"TransformOnly", false, 82}, {"TransformOnly", true, 83},
                     {"SigningPath", false, 84}, {"SigningPath", true, 85}] %}
      it "study4: {{ entry[0].id }}, {{ entry[1] ? "fixed random".id : "all-zero".id }} s₁ against random s₁" do
        measurement = Zen3Study.measure({{ entry[2] }}_u64, Zen3Study::Part::{{ entry[0].id }}, {{ entry[1] }})
        HmacTimingCheck.report("study4: {{ entry[0].id }}, {{ entry[1] ? "fixed random".id : "all-zero".id }} s₁ against random s₁", measurement)
      end
    {% end %}
  end
end
