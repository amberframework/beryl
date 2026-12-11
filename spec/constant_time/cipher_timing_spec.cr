require "./hmac_timing_spec"

# Constant-time check of the ciphers, by timing (see `TimingLeakMeasurement`).
#
#     crystal-alpha spec --release --tag constant_time
#
# Each example times one operation on inputs from two classes and requires
# that the two sets of timings cannot be told apart. The classes differ only
# in secret bytes: a fixed key against random keys, or a forged message that
# is wrong in its first tag byte against one that is wrong in its last.
#
# A message with the right tag against one with a wrong tag is not a pair
# for this check: the right one goes on to be decrypted, which takes longer
# by design, and whether a message was accepted is what `decrypt` returns.
module CipherTimingCheck
  BATCH_SIZE              = TimingLeakMeasurement::BATCH_SIZE
  MESSAGE_BYTESIZE        = 64
  ROUND_KEY_WORDS         = Beryl::Crypto::V1::BitslicedAdvancedEncryptionStandard::ROUND_KEY_WORD_COUNT
  HASH_STATE_WORDS        = Beryl::Crypto::V1::GaloisHash::STATE_WORD_COUNT
  AES_KEY_BYTESIZE        = 32
  AES_ROUND_COUNT         = 14
  POLY_KEY_BYTESIZE       = 32
  CHACHA20_KEY_BYTESIZE   = Beryl::Crypto::V1::ChaCha20StreamCipher::KEY_BYTESIZE
  CHACHA20_NONCE_BYTESIZE = Beryl::Crypto::V1::ChaCha20StreamCipher::NONCE_BYTESIZE

  # Long enough to reach the wide loops of the processor-instruction paths.
  LONG_MESSAGE_BYTESIZE = 1024

  def self.new_measurement(stream : UInt64) : {TimingLeakMeasurement, Random::PCG32}
    TimingLeakMeasurement.for_stream(HmacTimingCheck.measurements_per_class, stream)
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

  # Writes each slot of *storage* once, by the same copy for both classes:
  # *fixed_value* into the slots of the first class, fresh random bytes
  # from *random_source* into the others, so the two classes look alike
  # to the caches.
  def self.fill_fixed_value_against_random(storage : Bytes, fixed_value : Bytes, random_source : Bytes,
                                           list_of_classes : Array(Bool), generator : Random::PCG32) : Nil
    generator.random_bytes(random_source)
    list_of_classes.each_with_index do |is_second_class, slot|
      source = is_second_class ? HmacTimingCheck.slot_of(random_source, slot, fixed_value.size) : fixed_value
      source.copy_to(HmacTimingCheck.slot_of(storage, slot, fixed_value.size))
    end
  end

  # Lays out one forged message per slot: a copy of *sealed* with one bit
  # flipped in the first tag byte (first class) or the last (second class).
  def self.fill_forgeries(storage : Bytes, sealed : Bytes, tag_bytesize : Int32, list_of_classes : Array(Bool)) : Nil
    list_of_classes.each_with_index do |is_second_class, slot|
      forgery = HmacTimingCheck.slot_of(storage, slot, sealed.size)
      sealed.copy_to(forgery)
      forgery[is_second_class ? sealed.size - 1 : sealed.size - tag_bytesize] ^= 0x01_u8
    end
  end
end

private alias BitslicedAES = Beryl::Crypto::V1::BitslicedAdvancedEncryptionStandard

if RequestedSpecTag.includes?("constant_time")
  describe "cipher timing", tags: "constant_time" do
    it "the AES key schedule takes the same time for an all-zero key and for random keys" do
      measurement, generator = CipherTimingCheck.new_measurement(11_u64)
      list_of_keys = Bytes.new(CipherTimingCheck::BATCH_SIZE * CipherTimingCheck::AES_KEY_BYTESIZE)
      round_keys = Slice(UInt64).new(CipherTimingCheck::ROUND_KEY_WORDS, 0_u64)

      fill_batch = ->(list_of_classes : Array(Bool)) do
        CipherTimingCheck.fill_fixed_against_random(list_of_keys, CipherTimingCheck::AES_KEY_BYTESIZE, list_of_classes, generator, 0_u8)
      end
      prepare = ->(slot : Int32) { nil }
      measurement.run(fill_batch, prepare) do |slot|
        BitslicedAES.expand_key(HmacTimingCheck.slot_of(list_of_keys, slot, CipherTimingCheck::AES_KEY_BYTESIZE), round_keys)
      end

      HmacTimingCheck.report("AES-256 key schedule, all-zero key against random keys", measurement)
      measurement.shows_no_leak?.should be_true, measurement.replay.message
    end

    it "AES encrypts and decrypts a block in the same time under an all-zero key and under random keys" do
      {% for direction in %w[encrypt decrypt] %}
        measurement, generator = CipherTimingCheck.new_measurement({{ direction == "encrypt" ? 12_u64 : 13_u64 }})
        list_of_keys = Bytes.new(CipherTimingCheck::BATCH_SIZE * CipherTimingCheck::AES_KEY_BYTESIZE)
        list_of_round_keys = Slice(UInt64).new(CipherTimingCheck::BATCH_SIZE * CipherTimingCheck::ROUND_KEY_WORDS, 0_u64)
        block = measurement.replay.draw("block", 16, generator)
        output = Bytes.new(16)

        fill_batch = ->(list_of_classes : Array(Bool)) do
          CipherTimingCheck.fill_fixed_against_random(list_of_keys, CipherTimingCheck::AES_KEY_BYTESIZE, list_of_classes, generator, 0_u8)
          CipherTimingCheck::BATCH_SIZE.times do |slot|
            BitslicedAES.expand_key(
              HmacTimingCheck.slot_of(list_of_keys, slot, CipherTimingCheck::AES_KEY_BYTESIZE),
              list_of_round_keys[slot * CipherTimingCheck::ROUND_KEY_WORDS, CipherTimingCheck::ROUND_KEY_WORDS]
            )
          end
        end
        prepare = ->(slot : Int32) { nil }
        measurement.run(fill_batch, prepare) do |slot|
          BitslicedAES.{{ direction.id }}_blocks(
            list_of_round_keys[slot * CipherTimingCheck::ROUND_KEY_WORDS, CipherTimingCheck::ROUND_KEY_WORDS],
            CipherTimingCheck::AES_ROUND_COUNT, block, output
          )
        end

        HmacTimingCheck.report("AES-256 block {{ direction.id }}ion, all-zero key against random keys", measurement)
        measurement.shows_no_leak?.should be_true, measurement.replay.message
      {% end %}
    end

    it "AES encrypts a block in the same time for an all-zero block and for random blocks" do
      measurement, generator = CipherTimingCheck.new_measurement(14_u64)
      list_of_blocks = Bytes.new(CipherTimingCheck::BATCH_SIZE * 16)
      round_keys = Slice(UInt64).new(CipherTimingCheck::ROUND_KEY_WORDS, 0_u64)
      BitslicedAES.expand_key(measurement.replay.draw("key", 32, generator), round_keys)
      output = Bytes.new(16)

      fill_batch = ->(list_of_classes : Array(Bool)) do
        CipherTimingCheck.fill_fixed_against_random(list_of_blocks, 16, list_of_classes, generator, 0_u8)
      end
      prepare = ->(slot : Int32) { nil }
      measurement.run(fill_batch, prepare) do |slot|
        BitslicedAES.encrypt_blocks(round_keys, CipherTimingCheck::AES_ROUND_COUNT, HmacTimingCheck.slot_of(list_of_blocks, slot, 16), output)
      end

      HmacTimingCheck.report("AES-256 block encryption, all-zero block against random blocks", measurement)
      measurement.shows_no_leak?.should be_true, measurement.replay.message
    end

    it "GHASH takes the same time under an all-zero hash key and under random hash keys" do
      measurement, generator = CipherTimingCheck.new_measurement(15_u64)
      list_of_hash_keys = Bytes.new(CipherTimingCheck::BATCH_SIZE * 16)
      list_of_hash_states = Slice(UInt64).new(CipherTimingCheck::BATCH_SIZE * CipherTimingCheck::HASH_STATE_WORDS, 0_u64)
      message = measurement.replay.draw("message", CipherTimingCheck::MESSAGE_BYTESIZE, generator)

      fill_batch = ->(list_of_classes : Array(Bool)) do
        CipherTimingCheck.fill_fixed_against_random(list_of_hash_keys, 16, list_of_classes, generator, 0_u8)
        CipherTimingCheck::BATCH_SIZE.times do |slot|
          Beryl::Crypto::V1::GaloisHash.load_key(
            list_of_hash_states[slot * CipherTimingCheck::HASH_STATE_WORDS, CipherTimingCheck::HASH_STATE_WORDS],
            HmacTimingCheck.slot_of(list_of_hash_keys, slot, 16)
          )
        end
      end
      prepare = ->(slot : Int32) { nil }
      measurement.run(fill_batch, prepare) do |slot|
        Beryl::Crypto::V1::GaloisHash.absorb(
          list_of_hash_states[slot * CipherTimingCheck::HASH_STATE_WORDS, CipherTimingCheck::HASH_STATE_WORDS], message
        )
      end

      HmacTimingCheck.report("GHASH of 64 bytes, all-zero hash key against random hash keys", measurement)
      measurement.shows_no_leak?.should be_true, measurement.replay.message
    end

    it "Poly1305 takes the same time under an all-ones key and under random keys" do
      measurement, generator = CipherTimingCheck.new_measurement(16_u64)
      list_of_keys = Bytes.new(CipherTimingCheck::BATCH_SIZE * CipherTimingCheck::POLY_KEY_BYTESIZE)
      message = Bytes.new(CipherTimingCheck::MESSAGE_BYTESIZE, 0xff_u8)
      tag = Bytes.new(16)

      # An all-ones key and message drive every limb to its largest value,
      # the case where a carry or a final subtraction would show.
      fill_batch = ->(list_of_classes : Array(Bool)) do
        CipherTimingCheck.fill_fixed_against_random(list_of_keys, CipherTimingCheck::POLY_KEY_BYTESIZE, list_of_classes, generator, 0xff_u8)
      end
      prepare = ->(slot : Int32) { nil }
      measurement.run(fill_batch, prepare) do |slot|
        Beryl::Crypto::V1::Poly1305OneTimeAuthenticator.authenticate(
          HmacTimingCheck.slot_of(list_of_keys, slot, CipherTimingCheck::POLY_KEY_BYTESIZE), message, tag
        )
      end

      HmacTimingCheck.report("Poly1305 of 64 bytes, all-ones key against random keys", measurement)
      measurement.shows_no_leak?.should be_true, measurement.replay.message
    end

    # Each slot takes its own random nonce, alike for both classes, so the
    # key is the only difference, as in use, where a nonce never repeats
    # under one key. Under one nonce shared by every call, the all-zero key
    # made the same keystream each time, and on AMD EPYC 7763 (Zen 3)
    # runners that timed apart from random keys in about one process in
    # three (|t| up to 32 at 8,000,000 per class), while a fixed random key
    # under one nonce, and the all-zero key under a nonce per slot, passed
    # every time on the same hosts (draft pull request #75). The code has no
    # branch, index or variable-time instruction on the key, so that check
    # read the processor, not the code.
    it "ChaCha20 takes the same time under an all-zero key and under random keys" do
      measurement, generator = CipherTimingCheck.new_measurement(17_u64)
      list_of_keys = Bytes.new(CipherTimingCheck::BATCH_SIZE * CipherTimingCheck::CHACHA20_KEY_BYTESIZE)
      list_of_nonces = Bytes.new(CipherTimingCheck::BATCH_SIZE * CipherTimingCheck::CHACHA20_NONCE_BYTESIZE)
      message = measurement.replay.draw("message", CipherTimingCheck::MESSAGE_BYTESIZE, generator)
      output = Bytes.new(CipherTimingCheck::MESSAGE_BYTESIZE)

      fill_batch = ->(list_of_classes : Array(Bool)) do
        generator.random_bytes(list_of_nonces)
        CipherTimingCheck.fill_fixed_against_random(list_of_keys, CipherTimingCheck::CHACHA20_KEY_BYTESIZE, list_of_classes, generator, 0_u8)
      end
      prepare = ->(slot : Int32) { nil }
      measurement.run(fill_batch, prepare) do |slot|
        Beryl::Crypto::V1::ChaCha20StreamCipher.xor_keystream(
          HmacTimingCheck.slot_of(list_of_keys, slot, CipherTimingCheck::CHACHA20_KEY_BYTESIZE),
          HmacTimingCheck.slot_of(list_of_nonces, slot, CipherTimingCheck::CHACHA20_NONCE_BYTESIZE),
          1_u32, message, output
        )
      end

      HmacTimingCheck.report("ChaCha20 of 64 bytes, all-zero key against random keys", measurement)
      measurement.shows_no_leak?.should be_true, measurement.replay.message
    end

    {% for cipher in [{"ChaCha20-Poly1305", "Beryl::Crypto::V1::ChaCha20Poly1305", 21},
                      {"XChaCha20-Poly1305", "Beryl::Crypto::V1::XChaCha20Poly1305", 22},
                      {"AES-256-GCM", "Beryl::Crypto::V1::AESGCM", 23}] %}
      it "{{ cipher[0].id }} refuses a forgery in the same time whether its first tag byte or its last is wrong" do
        measurement, generator = CipherTimingCheck.new_measurement({{ cipher[2] }}_u64)
        cipher = {{ cipher[1].id }}.new(measurement.replay.draw("key", 32, generator))
        nonce = measurement.replay.draw("nonce", cipher.nonce_bytesize, generator)
        sealed = cipher.encrypt(measurement.replay.draw("message", CipherTimingCheck::MESSAGE_BYTESIZE, generator), nonce: nonce, associated_data: "header")
        list_of_forgeries = Bytes.new(CipherTimingCheck::BATCH_SIZE * sealed.size)
        plaintext = Bytes.new(CipherTimingCheck::MESSAGE_BYTESIZE)
        accepted_count = 0

        fill_batch = ->(list_of_classes : Array(Bool)) do
          CipherTimingCheck.fill_forgeries(list_of_forgeries, sealed, cipher.tag_bytesize, list_of_classes)
        end
        prepare = ->(slot : Int32) { nil }
        measurement.run(fill_batch, prepare) do |slot|
          is_accepted = cipher.decrypt(HmacTimingCheck.slot_of(list_of_forgeries, slot, sealed.size), into: plaintext, nonce: nonce, associated_data: "header")
          accepted_count += 1 if is_accepted
        end

        accepted_count.should eq(0)
        HmacTimingCheck.report("{{ cipher[0].id }} decrypt of a forgery, first tag byte wrong against last tag byte wrong", measurement)
        measurement.shows_no_leak?.should be_true, measurement.replay.message
      end
    {% end %}

    # The paths on the processor's instructions, sealing a message long
    # enough to reach their wide loops under one fixed key and under random
    # keys. The key is the secret that drives every instruction; the
    # message only meets the keystream in an XOR. Each slot takes its own
    # random nonce, alike for both classes, and the key setup runs untimed
    # in `prepare`. (Fixing the message instead does not work as a check on
    # Apple Silicon: a plain loop that XORs a fixed message with random
    # bytes times apart from one that XORs random messages, and OpenSSL's
    # ciphers do too, so that test reads the processor, not the code.)
    {% for cipher in [{"ChaCha20-Poly1305", "Beryl::Crypto::V1::ChaCha20Poly1305", 31},
                      {"XChaCha20-Poly1305", "Beryl::Crypto::V1::XChaCha20Poly1305", 32},
                      {"AES-256-GCM", "Beryl::Crypto::V1::AESGCM", 33}] %}
  it "{{ cipher[0].id }} seals 1 KiB in the same time under one fixed key and under random keys" do
    measurement, generator = CipherTimingCheck.new_measurement({{ cipher[2] }}_u64)
    list_of_keys = Bytes.new(CipherTimingCheck::BATCH_SIZE * CipherTimingCheck::AES_KEY_BYTESIZE)
    random_source = Bytes.new(list_of_keys.size)
    fixed_key = measurement.replay.draw("fixed key", CipherTimingCheck::AES_KEY_BYTESIZE, generator)
    cipher = {{ cipher[1].id }}.new(fixed_key)
    list_of_nonces = Bytes.new(CipherTimingCheck::BATCH_SIZE * cipher.nonce_bytesize)
    message = measurement.replay.draw("message", CipherTimingCheck::LONG_MESSAGE_BYTESIZE, generator)
    sealed = Bytes.new(CipherTimingCheck::LONG_MESSAGE_BYTESIZE + cipher.tag_bytesize)

    fill_batch = ->(list_of_classes : Array(Bool)) do
      generator.random_bytes(list_of_nonces)
      CipherTimingCheck.fill_fixed_value_against_random(list_of_keys, fixed_key, random_source, list_of_classes, generator)
    end
    prepare = ->(slot : Int32) do
      cipher = {{ cipher[1].id }}.new(HmacTimingCheck.slot_of(list_of_keys, slot, CipherTimingCheck::AES_KEY_BYTESIZE))
      nil
    end
    measurement.run(fill_batch, prepare) do |slot|
      nonce = HmacTimingCheck.slot_of(list_of_nonces, slot, cipher.nonce_bytesize)
      cipher.encrypt(message, into: sealed, nonce: nonce, associated_data: "header")
    end

    HmacTimingCheck.report("{{ cipher[0].id }} seal of 1 KiB, one fixed key against random keys", measurement)
    measurement.shows_no_leak?.should be_true, measurement.replay.message
  end
{% end %}

    it "AES-256-CBC encrypts and decrypts 1 KiB in the same time under one fixed key and under random keys" do
      measurement, generator = CipherTimingCheck.new_measurement(34_u64)
      list_of_keys = Bytes.new(CipherTimingCheck::BATCH_SIZE * CipherTimingCheck::AES_KEY_BYTESIZE)
      random_source = Bytes.new(list_of_keys.size)
      fixed_key = measurement.replay.draw("fixed key", CipherTimingCheck::AES_KEY_BYTESIZE, generator)
      cipher = Beryl::Crypto::Compatibility::AESCBC.new(fixed_key)
      list_of_initialization_vectors = Bytes.new(CipherTimingCheck::BATCH_SIZE * 16)
      message = measurement.replay.draw("message", CipherTimingCheck::LONG_MESSAGE_BYTESIZE, generator)
      ciphertext = Bytes.new(cipher.padded_bytesize(CipherTimingCheck::LONG_MESSAGE_BYTESIZE))
      padded_plaintext = Bytes.new(ciphertext.size)

      fill_batch = ->(list_of_classes : Array(Bool)) do
        generator.random_bytes(list_of_initialization_vectors)
        CipherTimingCheck.fill_fixed_value_against_random(list_of_keys, fixed_key, random_source, list_of_classes, generator)
      end
      prepare = ->(slot : Int32) do
        cipher = Beryl::Crypto::Compatibility::AESCBC.new(HmacTimingCheck.slot_of(list_of_keys, slot, CipherTimingCheck::AES_KEY_BYTESIZE))
        nil
      end
      measurement.run(fill_batch, prepare) do |slot|
        initialization_vector = HmacTimingCheck.slot_of(list_of_initialization_vectors, slot, 16)
        cipher.encrypt(message, into: ciphertext, initialization_vector: initialization_vector)
        cipher.decrypt(ciphertext, into: padded_plaintext, initialization_vector: initialization_vector)
      end

      HmacTimingCheck.report("AES-256-CBC encrypt and decrypt of 1 KiB, one fixed key against random keys", measurement)
      measurement.shows_no_leak?.should be_true, measurement.replay.message
    end

    it "AES-256-CTR encrypts 1 KiB in the same time under one fixed key and under random keys" do
      measurement, generator = CipherTimingCheck.new_measurement(39_u64)
      list_of_keys = Bytes.new(CipherTimingCheck::BATCH_SIZE * CipherTimingCheck::AES_KEY_BYTESIZE)
      random_source = Bytes.new(list_of_keys.size)
      fixed_key = measurement.replay.draw("fixed key", CipherTimingCheck::AES_KEY_BYTESIZE, generator)
      cipher = Beryl::Crypto::Compatibility::AESCTR.new(fixed_key)
      list_of_initial_counter_blocks = Bytes.new(CipherTimingCheck::BATCH_SIZE * 16)
      message = measurement.replay.draw("message", CipherTimingCheck::LONG_MESSAGE_BYTESIZE, generator)
      ciphertext = Bytes.new(CipherTimingCheck::LONG_MESSAGE_BYTESIZE)

      fill_batch = ->(list_of_classes : Array(Bool)) do
        generator.random_bytes(list_of_initial_counter_blocks)
        CipherTimingCheck.fill_fixed_value_against_random(list_of_keys, fixed_key, random_source, list_of_classes, generator)
      end
      prepare = ->(slot : Int32) do
        cipher = Beryl::Crypto::Compatibility::AESCTR.new(HmacTimingCheck.slot_of(list_of_keys, slot, CipherTimingCheck::AES_KEY_BYTESIZE))
        nil
      end
      measurement.run(fill_batch, prepare) do |slot|
        initial_counter_block = HmacTimingCheck.slot_of(list_of_initial_counter_blocks, slot, 16)
        cipher.encrypt(message, into: ciphertext, initial_counter_block: initial_counter_block)
      end

      HmacTimingCheck.report("AES-256-CTR encrypt of 1 KiB, one fixed key against random keys", measurement)
      measurement.shows_no_leak?.should be_true, measurement.replay.message
    end

    it "the CBC padding check takes the same time for well-formed padding and for random bytes" do
      measurement, generator = CipherTimingCheck.new_measurement(35_u64)
      list_of_blocks = Bytes.new(CipherTimingCheck::BATCH_SIZE * 16)
      padding_bytesize_sum = 0_u32

      # First class: sixteen bytes of 0x10, a whole block of padding. Second
      # class: random bytes, malformed about 254 times in 255.
      fill_batch = ->(list_of_classes : Array(Bool)) do
        CipherTimingCheck.fill_fixed_against_random(list_of_blocks, 16, list_of_classes, generator, 0x10_u8)
      end
      prepare = ->(slot : Int32) { nil }
      measurement.run(fill_batch, prepare) do |slot|
        padding_bytesize_sum &+= Beryl::Crypto::Compatibility::CipherBlockChaining.padding_bytesize(HmacTimingCheck.slot_of(list_of_blocks, slot, 16))
      end

      padding_bytesize_sum.should be > 0_u32
      HmacTimingCheck.report("CBC padding check, a block of padding against random bytes", measurement)
      measurement.shows_no_leak?.should be_true, measurement.replay.message
    end

    # The ChaCha20 layout above (a nonce per slot) must still show a key
    # that changes the running time: here a scan that stops at the first
    # nonzero key byte runs to the end only for the all-zero key. The count
    # of all-zero keys only keeps the scan from being optimized away.
    it "the harness reports ChaCha20 followed by a key scan that stops at the first nonzero byte" do
      measurement, generator = TimingLeakMeasurement.for_stream(Math.min(HmacTimingCheck.measurements_per_class, 500_000), 42_u64)
      list_of_keys = Bytes.new(CipherTimingCheck::BATCH_SIZE * CipherTimingCheck::CHACHA20_KEY_BYTESIZE)
      list_of_nonces = Bytes.new(CipherTimingCheck::BATCH_SIZE * CipherTimingCheck::CHACHA20_NONCE_BYTESIZE)
      message = measurement.replay.draw("message", CipherTimingCheck::MESSAGE_BYTESIZE, generator)
      output = Bytes.new(CipherTimingCheck::MESSAGE_BYTESIZE)
      all_zero_key_count = 0

      fill_batch = ->(list_of_classes : Array(Bool)) do
        generator.random_bytes(list_of_nonces)
        CipherTimingCheck.fill_fixed_against_random(list_of_keys, CipherTimingCheck::CHACHA20_KEY_BYTESIZE, list_of_classes, generator, 0_u8)
      end
      prepare = ->(slot : Int32) { nil }
      measurement.run(fill_batch, prepare) do |slot|
        key = HmacTimingCheck.slot_of(list_of_keys, slot, CipherTimingCheck::CHACHA20_KEY_BYTESIZE)
        Beryl::Crypto::V1::ChaCha20StreamCipher.xor_keystream(
          key, HmacTimingCheck.slot_of(list_of_nonces, slot, CipherTimingCheck::CHACHA20_NONCE_BYTESIZE), 1_u32, message, output
        )
        all_zero_key_count += key.all?(&.zero?) ? 1 : 0
      end

      all_zero_key_count.should be > 0
      HmacTimingCheck.report("planted leak (ChaCha20, then a key scan with an early exit), all-zero key against random keys", measurement)
      measurement.shows_no_leak?.should be_false
    end

    it "the harness reports a comparison that stops at the first wrong byte" do
      measurement, generator = TimingLeakMeasurement.for_stream(Math.min(HmacTimingCheck.measurements_per_class, 500_000), 41_u64)
      sealed = measurement.replay.draw("sealed", 80, generator)
      list_of_forgeries = Bytes.new(CipherTimingCheck::BATCH_SIZE * sealed.size)
      mismatch_count = 0

      fill_batch = ->(list_of_classes : Array(Bool)) do
        CipherTimingCheck.fill_forgeries(list_of_forgeries, sealed, 80, list_of_classes)
      end
      prepare = ->(slot : Int32) { nil }
      measurement.run(fill_batch, prepare) do |slot|
        forgery = HmacTimingCheck.slot_of(list_of_forgeries, slot, sealed.size)
        mismatch_count += 1 unless forgery == sealed
      end

      mismatch_count.should be > 0
      HmacTimingCheck.report("planted leak (a comparison with an early exit), first byte wrong against last byte wrong", measurement)
      measurement.shows_no_leak?.should be_false
    end
  end
end
