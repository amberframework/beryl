# TEMPORARY: investigating an intermittent timing-check failure on one
# runner family. Not for merging.
#
# One configurable form of the ML-DSA-87 response-step timing check
# (spec/constant_time/signature_timing_spec.cr). Each process reads its
# configuration from the environment once, outside every timed block:
#
#   BERYL_FIRST_CLASS, BERYL_SECOND_CLASS
#     zero          every coefficient 0
#     random        fresh random coefficients in every slot (the check's second class)
#     seed:N        one fixed vector drawn from seed N, the same in every slot
#     constant:K    every coefficient K
#     zeros:P:seed:N  a fixed vector from seed N with about P percent zeros
#     same          (second only) the first class's own source buffer
#     copy          (second only) a byte-identical copy of the first class's
#                   source in its own allocation
#   BERYL_STAGE
#     full          the check's timed block as written
#     copy          only the copy of s₁ and the clearing of the response
#     ntt           the copy, the clearing and NTT(s₁)
#     nttN          a copy of the NTT whose code after its prologue starts
#                   N bytes (0, 16, 32, 48) past a 64-byte boundary
#     mul           the NTT's loops with only the Montgomery multiplications
#     addsub        the NTT's loops with only the additions and subtractions
#     tail          slots hold NTT(s₁) already; the timed block is the
#                   copy, the clearing, ĉ ∘ ŝ₁, the inverse transform, the
#                   mask addition with reduction, and the scan
#   BERYL_SIGNATURE_CONSTANT_TIME_MEASUREMENTS   per class
#   BERYL_EXPERIMENT_LABEL                       printed with the result
require "../../spec/constant_time/signature_timing_spec"

class TimingLeakMeasurement
  # Signed t of each finished run at a few crop levels, and the crop level
  # of its largest |t|.
  getter list_of_run_details = [] of String

  private def measure_once(fill_batch : Array(Bool) -> Nil, prepare : Int32 -> Nil, timed : Int32 -> Nil) : Float64
    largest = previous_def
    signed = (0..CROP_THRESHOLD_COUNT).map { |index| welch_t(@statistics_of_first_class[index], @statistics_of_second_class[index]) }
    peak_index = (0..CROP_THRESHOLD_COUNT).max_by { |index| signed[index].abs }
    peak_level = peak_index == 0 ? "uncut" : "#{(100.0 * (1.0 - 0.5 ** (10.0 * peak_index / CROP_THRESHOLD_COUNT))).round(1)}%"
    @list_of_run_details << "|t|=#{largest.round(2)} signed-at-peak=#{signed[peak_index].round(2)} peak-crop=#{peak_level} " \
                            "t-uncut=#{signed[0].round(2)} t-50%=#{signed[10].round(2)} t-90%=#{signed[33].round(2)} t-99%=#{signed[66].round(2)} " \
                            "mean-first=#{@statistics_of_first_class[0].mean.round(1)} mean-second=#{@statistics_of_second_class[0].mean.round(1)}"
    largest
  end
end

module ResponseStepExperiment
  alias Ring = Beryl::Crypto::V1::ModuleLatticeDigitalSignature::PolynomialRing

  # The source of one class: nil means fresh random values in every slot.
  def self.source_of(setting : String, count : Int32, range : Range(Int32, Int32), first_source : Slice(Int32)?) : Slice(Int32)?
    case setting
    when "random" then nil
    when "zero"   then Slice(Int32).new(count, 0)
    when "same"   then first_source
    when "copy"
      raise ArgumentError.new("copy needs a fixed first class") unless first_source
      first_source.dup
    when .starts_with?("seed:")
      generator = Random::PCG32.new(setting.lchop("seed:").to_u64)
      Slice(Int32).new(count) { generator.rand(range) }
    when .starts_with?("constant:")
      Slice(Int32).new(count, setting.lchop("constant:").to_i)
    when .starts_with?("zeros:")
      # zeros:PERCENT:seed:N, a fixed vector from seed N with about PERCENT
      # of its coefficients set to zero and the rest drawn from −η..η.
      percent_text, seed_text = setting.lchop("zeros:").split(":seed:")
      percent = percent_text.to_i
      generator = Random::PCG32.new(seed_text.to_u64)
      Slice(Int32).new(count) { generator.rand(100) < percent ? 0 : generator.rand(range) }
    else
      raise ArgumentError.new("unknown secret setting #{setting}")
    end
  end

  # Writes every slot by the same loop: a draw for every coefficient, then
  # either the draw or the class's fixed source.
  def self.fill(storage : Slice(Int32), count : Int32, list_of_classes : Array(Bool), generator : Random::PCG32,
                range : Range(Int32, Int32), first_source : Slice(Int32)?, second_source : Slice(Int32)?) : Nil
    list_of_classes.each_with_index do |is_second_class, slot|
      target = SignatureTimingCheck.slot_of(storage, slot, count)
      source = is_second_class ? second_source : first_source
      if source
        count.times { |index| target[index] = (generator.rand(range) & 0) | source[index] }
      else
        count.times { |index| target[index] = generator.rand(range) }
      end
    end
  end

  # Copies of `PolynomialRing.ntt` whose code starts at a chosen offset
  # from a 64-byte boundary: an alignment directive, then that many bytes
  # of no-ops, then the same loops.
  {% for offset in [0, 16, 32, 48] %}
    @[NoInline]
    def self.ntt_at_offset_{{offset}}(coefficients : Pointer(Int32)) : Nil
      asm(".p2align 6\n.fill {{offset}}, 1, 0x90" :::: "volatile")
      zeta_index = 0
      length = 128
      while length > 0
        start = 0
        while start < Ring::COEFFICIENT_COUNT
          zeta_index += 1
          zeta = Ring::ZETAS.unsafe_fetch(zeta_index).to_i64
          index = start
          while index < start + length
            product = Ring.montgomery_reduce(zeta &* coefficients[index + length])
            coefficients[index + length] = coefficients[index] &- product
            coefficients[index] = coefficients[index] &+ product
            index += 1
          end
          start += 2 * length
        end
        length >>= 1
      end
    end
  {% end %}

  # The NTT's loop structure with only its multiplications: each butterfly
  # replaces the upper coefficient by its Montgomery product with ζ.
  @[NoInline]
  def self.multiplications_alone(coefficients : Pointer(Int32)) : Nil
    zeta_index = 0
    length = 128
    while length > 0
      start = 0
      while start < Ring::COEFFICIENT_COUNT
        zeta_index += 1
        zeta = Ring::ZETAS.unsafe_fetch(zeta_index).to_i64
        index = start
        while index < start + length
          coefficients[index + length] = Ring.montgomery_reduce(zeta &* coefficients[index + length])
          index += 1
        end
        start += 2 * length
      end
      length >>= 1
    end
  end

  # The NTT's loop structure with only its additions and subtractions: each
  # butterfly uses the upper coefficient itself in place of its product.
  @[NoInline]
  def self.additions_alone(coefficients : Pointer(Int32)) : Nil
    length = 128
    while length > 0
      start = 0
      while start < Ring::COEFFICIENT_COUNT
        index = start
        while index < start + length
          upper = coefficients[index + length]
          coefficients[index + length] = coefficients[index] &- upper
          coefficients[index] = coefficients[index] &+ upper
          index += 1
        end
        start += 2 * length
      end
      length >>= 1
    end
  end
end

if RequestedSpecTag.includes?("constant_time")
  describe "response step experiment", tags: "constant_time" do
    it "measures one configuration" do
      label = ENV["BERYL_EXPERIMENT_LABEL"]? || "unlabeled"
      stage = ENV["BERYL_STAGE"]? || "full"
      measurement, generator = SignatureTimingCheck.new_measurement(71_u64)
      parameters = SignatureTimingCheck::PARAMETERS
      n = SignatureTimingCheck::N
      count = parameters.column_count * n
      range = -parameters.eta..parameters.eta
      first_source = ResponseStepExperiment.source_of(ENV["BERYL_FIRST_CLASS"]? || "zero", count, range, nil)
      second_source = ResponseStepExperiment.source_of(ENV["BERYL_SECOND_CLASS"]? || "random", count, range, first_source)
      list_of_secrets = Slice(Int32).new(SignatureTimingCheck::BATCH_SIZE * count)
      challenge = Slice(Int32).new(n, 0)
      ResponseStepExperiment::Ring.sample_challenge(challenge.to_unsafe, Random::Secure.random_bytes(64), parameters.challenge_weight)
      ResponseStepExperiment::Ring.ntt(challenge.to_unsafe)
      mask = Slice(Int32).new(count) { Random::Secure.rand(-parameters.mask_range + 1..parameters.mask_range) }
      secret_ntt = Slice(Int32).new(count, 0)
      response = Slice(Int32).new(count, 0)
      joined_verdicts = 0
      STDOUT.puts "ADDRESSES label=#{label} secrets=0x#{list_of_secrets.to_unsafe.address.to_s(16)} " \
                  "secret_ntt=0x#{secret_ntt.to_unsafe.address.to_s(16)} response=0x#{response.to_unsafe.address.to_s(16)}"

      fill_batch = ->(list_of_classes : Array(Bool)) do
        ResponseStepExperiment.fill(list_of_secrets, count, list_of_classes, generator, range, first_source, second_source)
        if stage == "tail"
          (SignatureTimingCheck::BATCH_SIZE * parameters.column_count).times do |polynomial|
            ResponseStepExperiment::Ring.ntt(list_of_secrets.to_unsafe + polynomial * n)
          end
        end
        nil
      end
      prepare = ->(slot : Int32) { nil }
      Beryl::Crypto::DataIndependentTiming.run do
        measurement.run(fill_batch, prepare) do |slot|
          SignatureTimingCheck.slot_of(list_of_secrets, slot, count).copy_to(secret_ntt)
          response.fill(0)
          case stage
          when "copy"
          when "ntt"
            parameters.column_count.times { |index| ResponseStepExperiment::Ring.ntt(secret_ntt.to_unsafe + index * n) }
          when "ntt0"
            parameters.column_count.times { |index| ResponseStepExperiment.ntt_at_offset_0(secret_ntt.to_unsafe + index * n) }
          when "ntt16"
            parameters.column_count.times { |index| ResponseStepExperiment.ntt_at_offset_16(secret_ntt.to_unsafe + index * n) }
          when "ntt32"
            parameters.column_count.times { |index| ResponseStepExperiment.ntt_at_offset_32(secret_ntt.to_unsafe + index * n) }
          when "ntt48"
            parameters.column_count.times { |index| ResponseStepExperiment.ntt_at_offset_48(secret_ntt.to_unsafe + index * n) }
          when "mul"
            parameters.column_count.times { |index| ResponseStepExperiment.multiplications_alone(secret_ntt.to_unsafe + index * n) }
          when "addsub"
            parameters.column_count.times { |index| ResponseStepExperiment.additions_alone(secret_ntt.to_unsafe + index * n) }
          when "tail"
            parameters.column_count.times do |index|
              target = response.to_unsafe + index * n
              ResponseStepExperiment::Ring.add_pointwise_product(target, challenge.to_unsafe, secret_ntt.to_unsafe + index * n)
              ResponseStepExperiment::Ring.inverse_ntt(target)
              n.times { |position| target[position] = ResponseStepExperiment::Ring.reduce(target[position] &+ mask[index * n + position]) }
            end
            joined_verdicts |= ResponseStepExperiment::Ring.any_at_least?(response.to_unsafe, count, parameters.mask_range - parameters.beta).to_unsafe
          else
            parameters.column_count.times do |index|
              ResponseStepExperiment::Ring.ntt(secret_ntt.to_unsafe + index * n)
              target = response.to_unsafe + index * n
              ResponseStepExperiment::Ring.add_pointwise_product(target, challenge.to_unsafe, secret_ntt.to_unsafe + index * n)
              ResponseStepExperiment::Ring.inverse_ntt(target)
              n.times { |position| target[position] = ResponseStepExperiment::Ring.reduce(target[position] &+ mask[index * n + position]) }
            end
            joined_verdicts |= ResponseStepExperiment::Ring.any_at_least?(response.to_unsafe, count, parameters.mask_range - parameters.beta).to_unsafe
          end
        end
      end

      STDOUT.puts "EXPERIMENT #{label} stage=#{stage} per-class=#{measurement.measurements_per_class} " \
                  "runs=#{measurement.list_of_absolute_t.map(&.round(2)).join(",")} " \
                  "verdict=#{measurement.shows_no_leak? ? "pass" : "FAIL"} verdicts=#{joined_verdicts}"
      measurement.list_of_run_details.each_with_index { |detail, index| STDOUT.puts "DETAIL #{label} run#{index + 1} #{detail}" }
    end
  end
end
