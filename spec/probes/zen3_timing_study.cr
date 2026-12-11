# Study of the three timing checks that fail on AMD EPYC 7763 (Zen 3)
# runners: ML-DSA-87's response step, P-256 signing under the nonce 1 and
# P-256's generator multiplication by 1.
#
#     crystal-alpha build --release spec/probes/zen3_timing_study.cr -o zen3_timing_study
#     taskset -c 1 ./zen3_timing_study CYCLES > results.jsonl
#
# Each operation is measured under several pairs of classes, each pair run
# three times in full (no early verdict), so the numbers tell a code path
# from a host effect:
#   - the CI check's own pair (the extreme input against random inputs);
#   - one fixed random input against random inputs: a code path that
#     depends on the value shows here too, a shortcut on zeros does not;
#   - random against random (an A/A test): the host's own noise floor, since
#     the two classes cannot differ;
#   - fresh sparse (or dense) inputs against random ones: inputs that vary
#     like real secrets but carry few (or many) one bits, which separates
#     "a fixed input" from "a low Hamming weight";
#   - for signing, the scalar arithmetic alone (nonce to Montgomery form,
#     the blinded inversion, s), without the point multiplication.
# A control (ChaCha20, only additions, rotations and XORs) under the
# all-zero key and a fixed random key shows what the host does to code
# that cannot have a data-dependent path.
#
# One JSON object per run goes to standard output.
require "json"
require "../../src/beryl"
require "../support/timing_check_replay"
require "../support/timing_leak_measurement"

private alias P256 = Beryl::Crypto::V1::P256
private alias SignatureRing = Beryl::Crypto::V1::ModuleLatticeDigitalSignature::PolynomialRing
private alias ChaCha20 = Beryl::Crypto::V1::ChaCha20StreamCipher

module Zen3TimingStudy
  BATCH_SIZE             = TimingLeakMeasurement::BATCH_SIZE
  SCALAR_BYTESIZE        = 32
  RUNS_PER_PAIR          =  3
  P256_MEASUREMENTS      = ENV["STUDY_P256_MEASUREMENTS"]?.try(&.to_i) || 100_000
  SIGNATURE_MEASUREMENTS = ENV["STUDY_SIGNATURE_MEASUREMENTS"]?.try(&.to_i) || 20_000
  CHACHA20_MEASUREMENTS  = ENV["STUDY_CHACHA20_MEASUREMENTS"]?.try(&.to_i) || 200_000
  ML_DSA_87              = Beryl::Crypto::V1::ModuleLatticeDigitalSignature::ML_DSA_87
  N                      = SignatureRing::COEFFICIENT_COUNT
  SPARSE_ONE_BIT_COUNT   = 16
  GROUP_ORDER_MINUS_ONE  = P256::Arithmetic.big_endian_minus_small(P256::Arithmetic::GROUP_ORDER, 1_u8)

  # How one class lays out a P-256 scalar.
  enum ScalarClass
    One
    Fixed
    Random
    Sparse
    Dense
  end

  # How one class lays out s₁.
  enum SecretClass
    Zero
    Fixed
    Random
    Sparse
  end

  def self.random_scalar(scalar : Bytes, generator : Random::PCG32) : Nil
    loop do
      generator.random_bytes(scalar)
      break if P256::PrivateKey.in_range_bit(scalar) == 1
    end
  end

  # A scalar with SPARSE_ONE_BIT_COUNT one bits at random places (below n,
  # since n's top bits are all ones and these scalars are far below it).
  def self.sparse_scalar(scalar : Bytes, generator : Random::PCG32) : Nil
    scalar.fill(0_u8)
    placed = 0
    while placed < SPARSE_ONE_BIT_COUNT
      bit = generator.rand(8 * SCALAR_BYTESIZE - 1)
      byte_index = SCALAR_BYTESIZE - 1 - bit // 8
      mask = 1_u8 << (bit % 8)
      next unless scalar[byte_index] & mask == 0
      scalar[byte_index] |= mask
      placed += 1
    end
    scalar[SCALAR_BYTESIZE - 1] |= 1_u8 if scalar.all?(&.zero?)
  end

  # n − 1 − (a sparse scalar): nearly every bit one, and below n.
  def self.dense_scalar(scalar : Bytes, generator : Random::PCG32) : Nil
    sparse = Bytes.new(SCALAR_BYTESIZE)
    sparse_scalar(sparse, generator)
    borrow = 0
    (SCALAR_BYTESIZE - 1).downto(0) do |index|
      difference = GROUP_ORDER_MINUS_ONE[index].to_i - sparse[index] - borrow
      borrow = difference < 0 ? 1 : 0
      scalar[index] = (difference & 0xff).to_u8
    end
  end

  def self.lay_out_scalar(scalar : Bytes, scalar_class : ScalarClass, fixed : Bytes, generator : Random::PCG32) : Nil
    case scalar_class
    when .one?
      scalar.fill(0_u8)
      scalar[SCALAR_BYTESIZE - 1] = 1_u8
    when .fixed?
      fixed.copy_to(scalar)
    when .random?
      random_scalar(scalar, generator)
    when .sparse?
      sparse_scalar(scalar, generator)
    when .dense?
      dense_scalar(scalar, generator)
    end
  end

  def self.lay_out_secret(secret : Slice(Int32), secret_class : SecretClass, fixed : Slice(Int32), generator : Random::PCG32) : Nil
    eta = ML_DSA_87.eta
    secret.size.times do |index|
      # Every class draws the same values in the same loop, as the CI check
      # does, so the memory of each class is written the same way.
      drawn = generator.rand(-eta..eta)
      is_kept = generator.rand(8) == 0
      secret[index] = case secret_class
                      in .zero?   then drawn & 0
                      in .fixed?  then fixed[index]
                      in .random? then drawn
                      in .sparse? then is_kept ? drawn : 0
                      end
    end
  end

  def self.slot_of(storage : Bytes, slot : Int32, bytesize : Int32) : Bytes
    storage[slot * bytesize, bytesize]
  end

  def self.emit(check : String, first : String, second : String, stream : UInt64, measurement : TimingLeakMeasurement, cycle : Int32) : Nil
    measurement.list_of_run_summaries.each_with_index do |summary, run|
      STDOUT.puts({
        check: check, first_class: first, second_class: second, cycle: cycle, run: run,
        measurements_per_class: measurement.measurements_per_class,
        absolute_t: summary.largest_absolute_t, signed_t: summary.signed_t,
        first_mean_ns: summary.first_class_mean_nanoseconds, second_mean_ns: summary.second_class_mean_nanoseconds,
        seed: TimingCheckReplay.seed_text, stream: stream,
        inputs: measurement.replay.list_of_inputs.map { |name, printed| "#{name}=#{printed}" },
      }.to_json)
      STDOUT.flush
    end
  end

  # P-256: signing, the scalar part of signing, and generator multiplication.
  def self.study_p256(operation : String, first : ScalarClass, second : ScalarClass, stream : UInt64, cycle : Int32) : Nil
    generator = TimingCheckReplay.generator(stream)
    replay = TimingCheckReplay.new(stream)
    measurement = TimingLeakMeasurement.new(P256_MEASUREMENTS, generator, replay)
    key_bytes = Bytes.new(SCALAR_BYTESIZE)
    random_scalar(key_bytes, generator)
    private_key = P256::PrivateKey.new(key_bytes)
    digest = Bytes.new(32)
    generator.random_bytes(digest)
    fixed = Bytes.new(SCALAR_BYTESIZE)
    random_scalar(fixed, generator)
    replay.note("private key", key_bytes)
    replay.note("digest", digest)
    replay.note("fixed scalar", fixed)
    list_of_scalars = Bytes.new(BATCH_SIZE * SCALAR_BYTESIZE)

    # The scalar part of signing under a fixed r, as sign_with_nonce runs it.
    scalar_field = P256::Arithmetic::ScalarField
    r = scalar_field.to_montgomery(P256::Arithmetic.reduce_once_modulo_order(digest))
    digest_integer = scalar_field.to_montgomery(P256::Arithmetic.reduce_once_modulo_order(P256::Arithmetic.digest_to_integer(digest)))
    private_scalar = scalar_field.to_montgomery(P256::Arithmetic.limbs_from_big_endian(key_bytes))
    sink = 0_u64

    fill_batch = ->(list_of_classes : Array(Bool)) do
      list_of_classes.each_with_index do |is_second_class, slot|
        lay_out_scalar(slot_of(list_of_scalars, slot, SCALAR_BYTESIZE), is_second_class ? second : first, fixed, generator)
      end
      nil
    end
    prepare = ->(slot : Int32) { nil }
    Beryl::Crypto::DataIndependentTiming.run do
      case operation
      when "sign"
        measurement.run_exactly(RUNS_PER_PAIR, fill_batch, prepare) do |slot|
          private_key.sign_with_nonce(digest, slot_of(list_of_scalars, slot, SCALAR_BYTESIZE), format: Beryl::Crypto::V1::SignatureFormat::FixedWidth)
        end
      when "sign scalar part"
        measurement.run_exactly(RUNS_PER_PAIR, fill_batch, prepare) do |slot|
          nonce_scalar = scalar_field.to_montgomery(P256::Arithmetic.limbs_from_big_endian(slot_of(list_of_scalars, slot, SCALAR_BYTESIZE)))
          blinding_bytes = Random::Secure.random_bytes(SCALAR_BYTESIZE)
          blinding = scalar_field.to_montgomery(P256::Arithmetic.reduce_once_modulo_order(blinding_bytes))
          inverse_nonce = scalar_field.mul(blinding, P256::Arithmetic.scalar_invert(scalar_field.mul(nonce_scalar, blinding)))
          s = scalar_field.mul(inverse_nonce, scalar_field.add(digest_integer, scalar_field.mul(r, private_scalar)))
          sink ^= scalar_field.from_montgomery(s)[0]
        end
      else
        measurement.run_exactly(RUNS_PER_PAIR, fill_batch, prepare) do |slot|
          point = P256::Arithmetic.multiply_generator(slot_of(list_of_scalars, slot, SCALAR_BYTESIZE))
          sink ^= point.x[0]
        end
      end
    end
    emit("P-256 #{operation}", first.to_s, second.to_s, stream, measurement, cycle)
    STDERR.puts "sink #{sink}" if sink == 42
  end

  # ML-DSA-87's response step, exactly as the CI check times it.
  def self.study_response(first : SecretClass, second : SecretClass, stream : UInt64, cycle : Int32) : Nil
    generator = TimingCheckReplay.generator(stream)
    replay = TimingCheckReplay.new(stream)
    measurement = TimingLeakMeasurement.new(SIGNATURE_MEASUREMENTS, generator, replay)
    parameters = ML_DSA_87
    count = parameters.column_count * N
    challenge_seed = Bytes.new(64)
    generator.random_bytes(challenge_seed)
    replay.note("challenge seed", challenge_seed)
    replay.note("mask and fixed s₁", "drawn from the seed")
    challenge = Slice(Int32).new(N, 0)
    SignatureRing.sample_challenge(challenge.to_unsafe, challenge_seed, parameters.challenge_weight)
    SignatureRing.ntt(challenge.to_unsafe)
    mask = Slice(Int32).new(count) { generator.rand(-parameters.mask_range + 1..parameters.mask_range) }
    fixed = Slice(Int32).new(count) { generator.rand(-parameters.eta..parameters.eta) }
    list_of_secrets = Slice(Int32).new(BATCH_SIZE * count)
    secret_ntt = Slice(Int32).new(count, 0)
    response = Slice(Int32).new(count, 0)
    joined_verdicts = 0

    fill_batch = ->(list_of_classes : Array(Bool)) do
      list_of_classes.each_with_index do |is_second_class, slot|
        lay_out_secret(list_of_secrets[slot * count, count], is_second_class ? second : first, fixed, generator)
      end
      nil
    end
    prepare = ->(slot : Int32) { nil }
    Beryl::Crypto::DataIndependentTiming.run do
      measurement.run_exactly(RUNS_PER_PAIR, fill_batch, prepare) do |slot|
        list_of_secrets[slot * count, count].copy_to(secret_ntt)
        response.fill(0)
        parameters.column_count.times do |index|
          SignatureRing.ntt(secret_ntt.to_unsafe + index * N)
          target = response.to_unsafe + index * N
          SignatureRing.add_pointwise_product(target, challenge.to_unsafe, secret_ntt.to_unsafe + index * N)
          SignatureRing.inverse_ntt(target)
          N.times { |position| target[position] = SignatureRing.reduce(target[position] &+ mask[index * N + position]) }
        end
        joined_verdicts |= SignatureRing.any_at_least?(response.to_unsafe, count, parameters.mask_range - parameters.beta).to_unsafe
      end
    end
    emit("ML-DSA-87 response step", first.to_s, second.to_s, stream, measurement, cycle)
    STDERR.puts "verdicts #{joined_verdicts}" if joined_verdicts == 42
  end

  # The control: ChaCha20 on 64 bytes, under a fixed key (all zero or one
  # fixed random key) against random keys, or random against random.
  def self.study_chacha20(first : String, stream : UInt64, cycle : Int32) : Nil
    generator = TimingCheckReplay.generator(stream)
    replay = TimingCheckReplay.new(stream)
    measurement = TimingLeakMeasurement.new(CHACHA20_MEASUREMENTS, generator, replay)
    fixed_key = Bytes.new(32)
    generator.random_bytes(fixed_key) unless first == "Zero"
    replay.note("fixed key", fixed_key)
    nonce = Bytes.new(12)
    input = Bytes.new(64)
    output = Bytes.new(64)
    list_of_keys = Bytes.new(BATCH_SIZE * 32)

    fill_batch = ->(list_of_classes : Array(Bool)) do
      generator.random_bytes(list_of_keys)
      unless first == "Random"
        list_of_classes.each_with_index do |is_second_class, slot|
          fixed_key.copy_to(slot_of(list_of_keys, slot, 32)) unless is_second_class
        end
      end
      nil
    end
    prepare = ->(slot : Int32) { nil }
    measurement.run_exactly(RUNS_PER_PAIR, fill_batch, prepare) do |slot|
      ChaCha20.xor_keystream(slot_of(list_of_keys, slot, 32), nonce, 0_u32, input, output)
    end
    emit("ChaCha20 64 bytes (control)", first, "Random", stream, measurement, cycle)
  end

  record Pair, name : String, action : Proc(UInt64, Int32, Nil)

  def self.list_of_pairs : Array(Pair)
    list = [] of Pair
    {"sign", "generator"}.each do |operation|
      [{ScalarClass::One, ScalarClass::Random}, {ScalarClass::Fixed, ScalarClass::Random},
       {ScalarClass::Random, ScalarClass::Random}, {ScalarClass::Sparse, ScalarClass::Random},
       {ScalarClass::Dense, ScalarClass::Random}].each do |first, second|
        list << Pair.new("#{operation} #{first}", ->(stream : UInt64, cycle : Int32) { study_p256(operation, first, second, stream, cycle) })
      end
    end
    {ScalarClass::One, ScalarClass::Fixed}.each do |first|
      list << Pair.new("sign scalar part #{first}", ->(stream : UInt64, cycle : Int32) { study_p256("sign scalar part", first, ScalarClass::Random, stream, cycle) })
    end
    [SecretClass::Zero, SecretClass::Fixed, SecretClass::Random, SecretClass::Sparse].each do |first|
      list << Pair.new("response #{first}", ->(stream : UInt64, cycle : Int32) { study_response(first, SecretClass::Random, stream, cycle) })
    end
    {"Zero", "Fixed", "Random"}.each do |first|
      list << Pair.new("chacha20 #{first}", ->(stream : UInt64, cycle : Int32) { study_chacha20(first, stream, cycle) })
    end
    list
  end

  def self.main(cycle_count : Int32) : Nil
    order = TimingCheckReplay.generator(999_u64)
    list = list_of_pairs
    cycle_count.times do |cycle|
      # A fresh order each cycle, so drift over the job's life is spread
      # over every pair rather than landing on the last ones.
      list.shuffle(order).each_with_index do |pair, index|
        STDERR.puts "cycle #{cycle}: #{pair.name}"
        pair.action.call(1_000_u64 * (cycle + 1) + index, cycle)
      end
    end
  end
end

Zen3TimingStudy.main((ARGV[0]? || "2").to_i)
