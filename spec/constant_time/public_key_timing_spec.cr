require "./hmac_timing_spec"

# Constant-time check of the elliptic-curve operations that read a secret
# scalar, by timing (see `TimingLeakMeasurement`).
#
#     crystal-alpha spec --release --tag constant_time spec/constant_time/public_key_timing_spec.cr
#
# Each example times one operation under a fixed secret against random
# secrets. The fixed secrets are the ones most likely to take a shortcut:
# an all-zero X25519 scalar and Ed25519 seed, and the scalar 1 on P-256,
# whose windows are all zero but the last, so the table lookups pick the
# neutral point again and again; the same scalar 1 on P-384, whose
# shared-secret multiplication is the secp384r1 TLS key exchange.
#
# Each operation is timed with the processor's Data Independent Timing mode
# on, as the library runs it (`DataIndependentTiming.run` around every
# operation on a private key). On Apple M4 with the mode off, P-256's
# generator multiplication by 1 ran measurably faster than by random
# scalars (|t| = 21 at 1,000,000 measurements per class): its running sum
# stays at infinity, Z = 0, for most windows, and without the mode the
# processor may take less time on such operands.
#
# 1,000,000 measurements per class by default
# (BERYL_PUBLIC_KEY_CONSTANT_TIME_MEASUREMENTS overrides it; an operation
# here takes a thousand times as long as an HMAC, so CI runs fewer).
module PublicKeyTimingCheck
  DEFAULT_MEASUREMENTS_PER_CLASS = 1_000_000
  BATCH_SIZE                     = TimingLeakMeasurement::BATCH_SIZE
  SCALAR_BYTESIZE                = 32
  P384_SCALAR_BYTESIZE           = 48

  def self.measurements_per_class : Int32
    ENV["BERYL_PUBLIC_KEY_CONSTANT_TIME_MEASUREMENTS"]?.try(&.to_i) || DEFAULT_MEASUREMENTS_PER_CLASS
  end

  def self.new_measurement(stream : UInt64) : {TimingLeakMeasurement, Random::PCG32}
    TimingLeakMeasurement.for_stream(measurements_per_class, stream)
  end

  # Fills *storage* with random bytes, then overwrites the slots of the
  # first class with *fixed_byte*.
  def self.fill_fixed_against_random(storage : Bytes, slot_bytesize : Int32, list_of_classes : Array(Bool),
                                     generator : Random::PCG32, fixed_byte : UInt8) : Nil
    generator.random_bytes(storage)
    list_of_classes.each_with_index do |is_second_class, slot|
      next if is_second_class
      HmacTimingCheck.slot_of(storage, slot, slot_bytesize).fill(fixed_byte)
    end
  end

  # A P-256 private key drawn from *generator*, recorded under *name*.
  def self.p256_private_key(name : String, measurement : TimingLeakMeasurement, generator : Random::PCG32) : P256::PrivateKey
    scalar = Bytes.new(SCALAR_BYTESIZE)
    loop do
      generator.random_bytes(scalar)
      break if P256::PrivateKey.in_range_bit(scalar) == 1
    end
    measurement.replay.note(name, scalar)
    P256::PrivateKey.new(scalar)
  end

  # A P-384 private key drawn from *generator*, recorded under *name*.
  def self.p384_private_key(name : String, measurement : TimingLeakMeasurement, generator : Random::PCG32) : P384::PrivateKey
    scalar = Bytes.new(P384_SCALAR_BYTESIZE)
    loop do
      generator.random_bytes(scalar)
      break if P384::PrivateKey.in_range_bit(scalar) == 1
    end
    measurement.replay.note(name, scalar)
    P384::PrivateKey.new(scalar)
  end

  # The big-endian P-256 scalar 1.
  def self.scalar_one : Bytes
    scalar = Bytes.new(SCALAR_BYTESIZE)
    scalar[SCALAR_BYTESIZE - 1] = 1_u8
    scalar
  end

  # Lays out one P-384 scalar per slot: 1 for the first class, a random
  # scalar below n for the second.
  def self.fill_p384_scalars(storage : Bytes, list_of_classes : Array(Bool), generator : Random::PCG32) : Nil
    list_of_classes.each_with_index do |is_second_class, slot|
      scalar = HmacTimingCheck.slot_of(storage, slot, P384_SCALAR_BYTESIZE)
      if is_second_class
        loop do
          generator.random_bytes(scalar)
          break if P384::PrivateKey.in_range_bit(scalar) == 1
        end
      else
        scalar.fill(0_u8)
        scalar[P384_SCALAR_BYTESIZE - 1] = 1_u8
      end
    end
  end

  # Lays out one P-256 scalar per slot: 1 for the first class, a random
  # scalar below n for the second.
  def self.fill_p256_scalars(storage : Bytes, list_of_classes : Array(Bool), generator : Random::PCG32) : Nil
    one = scalar_one
    list_of_classes.each_with_index do |is_second_class, slot|
      scalar = HmacTimingCheck.slot_of(storage, slot, SCALAR_BYTESIZE)
      if is_second_class
        loop do
          generator.random_bytes(scalar)
          break if P256::PrivateKey.in_range_bit(scalar) == 1
        end
      else
        one.copy_to(scalar)
      end
    end
  end
end

private alias X25519 = Beryl::Crypto::V1::X25519
private alias Ed25519 = Beryl::Crypto::V1::Ed25519
private alias P256 = Beryl::Crypto::V1::P256
private alias P384 = Beryl::Crypto::V1::P384
private alias SignatureNonce = Beryl::Crypto::V1::DeterministicSignatureNonce(Beryl::Crypto::V1::SHA256)

if RequestedSpecTag.includes?("constant_time")
  describe "public-key timing", tags: "constant_time" do
    it "X25519 multiplies in the same time by an all-zero scalar and by random scalars" do
      measurement, generator = PublicKeyTimingCheck.new_measurement(131_u64)
      list_of_scalars = Bytes.new(PublicKeyTimingCheck::BATCH_SIZE * PublicKeyTimingCheck::SCALAR_BYTESIZE)
      peer_u = X25519::PrivateKey.new(measurement.replay.draw("peer private key", 32, generator)).public_key.to_slice

      fill_batch = ->(list_of_classes : Array(Bool)) do
        PublicKeyTimingCheck.fill_fixed_against_random(list_of_scalars, PublicKeyTimingCheck::SCALAR_BYTESIZE, list_of_classes, generator, 0_u8)
      end
      prepare = ->(slot : Int32) { nil }
      Beryl::Crypto::DataIndependentTiming.run do
        measurement.run(fill_batch, prepare) do |slot|
          X25519.scalar_multiply(HmacTimingCheck.slot_of(list_of_scalars, slot, PublicKeyTimingCheck::SCALAR_BYTESIZE), peer_u)
        end
      end

      HmacTimingCheck.report("X25519 scalar multiplication, all-zero scalar against random scalars", measurement)
      measurement.shows_no_leak?.should be_true, measurement.replay.message
    end

    it "X25519 derives a public key in the same time from an all-zero scalar and from random scalars" do
      measurement, generator = PublicKeyTimingCheck.new_measurement(138_u64)
      list_of_scalars = Bytes.new(PublicKeyTimingCheck::BATCH_SIZE * PublicKeyTimingCheck::SCALAR_BYTESIZE)

      fill_batch = ->(list_of_classes : Array(Bool)) do
        PublicKeyTimingCheck.fill_fixed_against_random(list_of_scalars, PublicKeyTimingCheck::SCALAR_BYTESIZE, list_of_classes, generator, 0_u8)
      end
      prepare = ->(slot : Int32) { nil }
      Beryl::Crypto::DataIndependentTiming.run do
        measurement.run(fill_batch, prepare) do |slot|
          X25519.multiply_base_point(HmacTimingCheck.slot_of(list_of_scalars, slot, PublicKeyTimingCheck::SCALAR_BYTESIZE))
        end
      end

      HmacTimingCheck.report("X25519 public key, all-zero scalar against random scalars", measurement)
      measurement.shows_no_leak?.should be_true, measurement.replay.message
    end

    it "Ed25519 derives a key in the same time from an all-zero seed and from random seeds" do
      measurement, generator = PublicKeyTimingCheck.new_measurement(132_u64)
      list_of_seeds = Bytes.new(PublicKeyTimingCheck::BATCH_SIZE * PublicKeyTimingCheck::SCALAR_BYTESIZE)

      fill_batch = ->(list_of_classes : Array(Bool)) do
        PublicKeyTimingCheck.fill_fixed_against_random(list_of_seeds, PublicKeyTimingCheck::SCALAR_BYTESIZE, list_of_classes, generator, 0_u8)
      end
      prepare = ->(slot : Int32) { nil }
      Beryl::Crypto::DataIndependentTiming.run do
        measurement.run(fill_batch, prepare) do |slot|
          Ed25519::SigningKey.new(HmacTimingCheck.slot_of(list_of_seeds, slot, PublicKeyTimingCheck::SCALAR_BYTESIZE))
        end
      end

      HmacTimingCheck.report("Ed25519 key derivation, all-zero seed against random seeds", measurement)
      measurement.shows_no_leak?.should be_true, measurement.replay.message
    end

    it "Ed25519 signs in the same time under the all-zero seed and under random seeds" do
      measurement, generator = PublicKeyTimingCheck.new_measurement(133_u64)
      list_of_seeds = Bytes.new(PublicKeyTimingCheck::BATCH_SIZE * PublicKeyTimingCheck::SCALAR_BYTESIZE)
      # Placeholders until the first batch lays out each slot's key.
      list_of_keys = Array(Ed25519::SigningKey).new(PublicKeyTimingCheck::BATCH_SIZE) { Ed25519::SigningKey.new(Bytes.new(32)) }
      message = measurement.replay.draw("message", 64, generator)

      fill_batch = ->(list_of_classes : Array(Bool)) do
        PublicKeyTimingCheck.fill_fixed_against_random(list_of_seeds, PublicKeyTimingCheck::SCALAR_BYTESIZE, list_of_classes, generator, 0_u8)
        PublicKeyTimingCheck::BATCH_SIZE.times do |slot|
          list_of_keys[slot] = Ed25519::SigningKey.new(HmacTimingCheck.slot_of(list_of_seeds, slot, PublicKeyTimingCheck::SCALAR_BYTESIZE))
        end
      end
      prepare = ->(slot : Int32) { nil }
      Beryl::Crypto::DataIndependentTiming.run do
        measurement.run(fill_batch, prepare) do |slot|
          list_of_keys[slot].sign(message)
        end
      end

      HmacTimingCheck.report("Ed25519 signing, all-zero seed against random seeds", measurement)
      measurement.shows_no_leak?.should be_true, measurement.replay.message
    end

    it "P-256 multiplies the generator in the same time by 1 and by random scalars" do
      measurement, generator = PublicKeyTimingCheck.new_measurement(134_u64)
      list_of_scalars = Bytes.new(PublicKeyTimingCheck::BATCH_SIZE * PublicKeyTimingCheck::SCALAR_BYTESIZE)

      fill_batch = ->(list_of_classes : Array(Bool)) do
        PublicKeyTimingCheck.fill_p256_scalars(list_of_scalars, list_of_classes, generator)
      end
      prepare = ->(slot : Int32) { nil }
      Beryl::Crypto::DataIndependentTiming.run do
        measurement.run(fill_batch, prepare) do |slot|
          P256::Arithmetic.multiply_generator(HmacTimingCheck.slot_of(list_of_scalars, slot, PublicKeyTimingCheck::SCALAR_BYTESIZE))
        end
      end

      HmacTimingCheck.report("P-256 generator multiplication, scalar 1 against random scalars", measurement)
      measurement.shows_no_leak?.should be_true, measurement.replay.message
    end

    it "P-256 agrees on a shared secret in the same time under the key 1 and under random keys" do
      measurement, generator = PublicKeyTimingCheck.new_measurement(135_u64)
      list_of_scalars = Bytes.new(PublicKeyTimingCheck::BATCH_SIZE * PublicKeyTimingCheck::SCALAR_BYTESIZE)
      peer_key = PublicKeyTimingCheck.p256_private_key("peer private key", measurement, generator)
      peer_multiples = P256::Arithmetic.multiples_of(peer_key.public_key.point)

      fill_batch = ->(list_of_classes : Array(Bool)) do
        PublicKeyTimingCheck.fill_p256_scalars(list_of_scalars, list_of_classes, generator)
      end
      prepare = ->(slot : Int32) { nil }
      Beryl::Crypto::DataIndependentTiming.run do
        measurement.run(fill_batch, prepare) do |slot|
          P256::Arithmetic.multiply_constant_time(HmacTimingCheck.slot_of(list_of_scalars, slot, PublicKeyTimingCheck::SCALAR_BYTESIZE), peer_multiples)
        end
      end

      HmacTimingCheck.report("P-256 shared-secret multiplication, key 1 against random keys", measurement)
      measurement.shows_no_leak?.should be_true, measurement.replay.message
    end

    it "P-384 multiplies the generator in the same time by 1 and by random scalars" do
      measurement, generator = PublicKeyTimingCheck.new_measurement(139_u64)
      list_of_scalars = Bytes.new(PublicKeyTimingCheck::BATCH_SIZE * PublicKeyTimingCheck::P384_SCALAR_BYTESIZE)

      fill_batch = ->(list_of_classes : Array(Bool)) do
        PublicKeyTimingCheck.fill_p384_scalars(list_of_scalars, list_of_classes, generator)
      end
      prepare = ->(slot : Int32) { nil }
      Beryl::Crypto::DataIndependentTiming.run do
        measurement.run(fill_batch, prepare) do |slot|
          P384::Arithmetic.multiply_generator(HmacTimingCheck.slot_of(list_of_scalars, slot, PublicKeyTimingCheck::P384_SCALAR_BYTESIZE))
        end
      end

      HmacTimingCheck.report("P-384 generator multiplication, scalar 1 against random scalars", measurement)
      measurement.shows_no_leak?.should be_true, measurement.replay.message
    end

    it "P-384 agrees on a shared secret in the same time under the key 1 and under random keys" do
      measurement, generator = PublicKeyTimingCheck.new_measurement(140_u64)
      list_of_scalars = Bytes.new(PublicKeyTimingCheck::BATCH_SIZE * PublicKeyTimingCheck::P384_SCALAR_BYTESIZE)
      peer_key = PublicKeyTimingCheck.p384_private_key("peer private key", measurement, generator)
      peer_multiples = P384::Arithmetic.multiples_of(peer_key.public_key.point)

      fill_batch = ->(list_of_classes : Array(Bool)) do
        PublicKeyTimingCheck.fill_p384_scalars(list_of_scalars, list_of_classes, generator)
      end
      prepare = ->(slot : Int32) { nil }
      Beryl::Crypto::DataIndependentTiming.run do
        measurement.run(fill_batch, prepare) do |slot|
          P384::Arithmetic.multiply_constant_time(HmacTimingCheck.slot_of(list_of_scalars, slot, PublicKeyTimingCheck::P384_SCALAR_BYTESIZE), peer_multiples)
        end
      end

      HmacTimingCheck.report("P-384 shared-secret multiplication, key 1 against random keys", measurement)
      measurement.shows_no_leak?.should be_true, measurement.replay.message
    end

    it "P-256 signs in the same time with the nonce 1 and with random nonces" do
      measurement, generator = PublicKeyTimingCheck.new_measurement(136_u64)
      list_of_nonces = Bytes.new(PublicKeyTimingCheck::BATCH_SIZE * PublicKeyTimingCheck::SCALAR_BYTESIZE)
      private_key = PublicKeyTimingCheck.p256_private_key("private key", measurement, generator)
      digest = measurement.replay.draw("digest", 32, generator)

      fill_batch = ->(list_of_classes : Array(Bool)) do
        PublicKeyTimingCheck.fill_p256_scalars(list_of_nonces, list_of_classes, generator)
      end
      prepare = ->(slot : Int32) { nil }
      Beryl::Crypto::DataIndependentTiming.run do
        measurement.run(fill_batch, prepare) do |slot|
          nonce = HmacTimingCheck.slot_of(list_of_nonces, slot, PublicKeyTimingCheck::SCALAR_BYTESIZE)
          private_key.sign_with_nonce(digest, nonce, format: Beryl::Crypto::V1::SignatureFormat::FixedWidth)
        end
      end

      HmacTimingCheck.report("P-256 signing, nonce 1 against random nonces", measurement)
      measurement.shows_no_leak?.should be_true, measurement.replay.message
    end

    it "P-384 signs in the same time with the nonce 1 and with random nonces" do
      measurement, generator = PublicKeyTimingCheck.new_measurement(141_u64)
      list_of_nonces = Bytes.new(PublicKeyTimingCheck::BATCH_SIZE * PublicKeyTimingCheck::P384_SCALAR_BYTESIZE)
      private_key = PublicKeyTimingCheck.p384_private_key("private key", measurement, generator)
      digest = measurement.replay.draw("digest", 48, generator)

      fill_batch = ->(list_of_classes : Array(Bool)) do
        PublicKeyTimingCheck.fill_p384_scalars(list_of_nonces, list_of_classes, generator)
      end
      prepare = ->(slot : Int32) { nil }
      Beryl::Crypto::DataIndependentTiming.run do
        measurement.run(fill_batch, prepare) do |slot|
          nonce = HmacTimingCheck.slot_of(list_of_nonces, slot, PublicKeyTimingCheck::P384_SCALAR_BYTESIZE)
          private_key.sign_with_nonce(digest, nonce, format: Beryl::Crypto::V1::SignatureFormat::FixedWidth)
        end
      end

      HmacTimingCheck.report("P-384 signing, nonce 1 against random nonces", measurement)
      measurement.shows_no_leak?.should be_true, measurement.replay.message
    end

    it "the RFC 6979 nonce takes the same time for the private key 1 and for random keys" do
      measurement, generator = PublicKeyTimingCheck.new_measurement(137_u64)
      list_of_scalars = Bytes.new(PublicKeyTimingCheck::BATCH_SIZE * PublicKeyTimingCheck::SCALAR_BYTESIZE)
      digest_integer = measurement.replay.draw("digest integer", 32, generator)
      digest_integer[0] &= 0x7f_u8

      fill_batch = ->(list_of_classes : Array(Bool)) do
        PublicKeyTimingCheck.fill_p256_scalars(list_of_scalars, list_of_classes, generator)
      end
      prepare = ->(slot : Int32) { nil }
      Beryl::Crypto::DataIndependentTiming.run do
        measurement.run(fill_batch, prepare) do |slot|
          SignatureNonce.generate(HmacTimingCheck.slot_of(list_of_scalars, slot, PublicKeyTimingCheck::SCALAR_BYTESIZE),
            digest_integer, P256::Arithmetic::GROUP_ORDER)
        end
      end

      HmacTimingCheck.report("RFC 6979 nonce for P-256, key 1 against random keys", measurement)
      measurement.shows_no_leak?.should be_true, measurement.replay.message
    end
  end
end
