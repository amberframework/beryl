require "../../../spec_helper"
require "../../../support/module_lattice_digital_signature_vectors"

private alias Ring = Beryl::Crypto::V1::ModuleLatticeDigitalSignature::PolynomialRing

describe Beryl::Crypto::V1::ModuleLatticeDigitalSignature::PolynomialRing do
  it "computes the constants of the pq-crystals reference code" do
    # QINV, the first Montgomery-form zeta, and f = 2^64 / 256 mod q.
    Ring::Q_INVERSE.should eq(58_728_449)
    Ring::ZETAS[0].should eq(((1_i64 << 32) % Ring::Q).to_i32)
    Ring::ZETAS[1].should eq(25_847)
    Ring::INVERSE_NTT_FACTOR.should eq(41_978)
    (Ring::Q.to_i64 * Ring::Q_INVERSE.to_u32! % (1_i64 << 32)).should eq(1)
  end

  it "returns to the same polynomial through the transform and its inverse" do
    coefficients = Slice(Int32).new(256) { Random::Secure.rand(Ring::Q) }
    transformed = coefficients.dup
    Ring.ntt(transformed.to_unsafe)
    # The inverse keeps a factor of 2^32, which a product with 2⁻³² removes.
    one = Slice(Int32).new(256, 0)
    one[0] = 1
    Ring.ntt(one.to_unsafe)
    product = Slice(Int32).new(256, 0)
    Ring.add_pointwise_product(product.to_unsafe, transformed.to_unsafe, one.to_unsafe)
    Ring.inverse_ntt(product.to_unsafe)
    product.map { |value| Ring.canonical(value) }.should eq(coefficients)
  end

  it "splits every value of 0...q as Power2Round and Decompose define" do
    {(Ring::Q - 1) // 88, (Ring::Q - 1) // 32}.each do |low_order_range|
      values = [0, 1, low_order_range, low_order_range + 1, 2 * low_order_range, Ring::Q - 1 - low_order_range, Ring::Q - low_order_range, Ring::Q - 1]
      1_000.times { values << Random::Secure.rand(Ring::Q) }
      values.each do |value|
        high, low = Ring.decompose(value, low_order_range)
        low.should be > -low_order_range - 1
        low.should be <= low_order_range
        if value - low == Ring::Q - 1
          fail "the top bucket did not wrap for #{value}"
        end
        ((high.to_i64 * 2 * low_order_range + low) % Ring::Q).should eq(value % Ring::Q) unless high == 0 && value > Ring::Q // 2
        high.should be < (Ring::Q - 1) // (2 * low_order_range)

        top, bottom = Ring.power2round(value)
        (top * 8192 + bottom).should eq(value)
        bottom.should be > -4096
        bottom.should be <= 4096
      end
    end
  end

  it "packs and unpacks coefficients of every width the encodings use" do
    {3 => 2, 4 => 4, 13 => 4096, 18 => 1 << 17, 20 => 1 << 19}.each do |bit_count, offset|
      coefficients = Slice(Int32).new(256) { Random::Secure.rand(-offset + 1..offset) }
      packed = Bytes.new(32 * bit_count)
      Ring.pack(packed, coefficients.to_unsafe, bit_count, offset)
      unpacked = Slice(Int32).new(256, 0)
      Ring.unpack_offset(unpacked.to_unsafe, packed, bit_count, offset)
      unpacked.should eq(coefficients)
    end
    {4, 6, 10}.each do |bit_count|
      coefficients = Slice(Int32).new(256) { Random::Secure.rand(1 << bit_count) }
      packed = Bytes.new(32 * bit_count)
      Ring.pack(packed, coefficients.to_unsafe, bit_count)
      unpacked = Slice(Int32).new(256, 0)
      Ring.unpack(unpacked.to_unsafe, packed, bit_count)
      unpacked.should eq(coefficients)
    end
  end

  it "samples a challenge with exactly τ coefficients of ±1" do
    {39, 49, 60}.each do |weight|
      challenge = Slice(Int32).new(256, 0)
      Ring.sample_challenge(challenge.to_unsafe, Random::Secure.random_bytes(64), weight)
      challenge.count { |value| value == 1 || value == -1 }.should eq(weight)
      challenge.count(&.zero?).should eq(256 - weight)
    end
  end

  it "samples the same challenge in fixed work as FIPS 204 Algorithm 29 does" do
    generator = Random.new(204)
    {39 => 32, 49 => 48, 60 => 64}.each do |weight, challenge_hash_size|
      500.times do
        challenge_hash = generator.random_bytes(challenge_hash_size)
        expected = Slice(Int32).new(256, 7)
        sampled = Slice(Int32).new(256, 7)
        Ring.sample_challenge(expected.to_unsafe, challenge_hash, weight)
        Ring.sample_challenge_in_constant_time(sampled.to_unsafe, challenge_hash, weight).should be_true
        sampled.should eq(expected)
        sampled.count { |coefficient| coefficient != 0 }.should eq(weight)
      end
    end
  end

  it "computes the hint bit with masks as the reference code computes it with comparisons" do
    {(Ring::Q - 1) // 88, (Ring::Q - 1) // 32}.each do |low_order_range|
      list_of_low_parts = [-2 * low_order_range, -low_order_range - 1, -low_order_range, -low_order_range + 1, -1, 0, 1,
                           low_order_range - 1, low_order_range, low_order_range + 1, 2 * low_order_range]
      list_of_low_parts.each do |low|
        {0, 1, 15, 43}.each do |high|
          expected = low > low_order_range || low < -low_order_range || (low == -low_order_range && high != 0) ? 1 : 0
          Ring.hint_bit(low, high, low_order_range).should eq(expected)
        end
      end
    end
  end
end

{% for size, sizes in {44 => {1312, 2560, 2420, 4, 4, 2, 3}, 65 => {1952, 4032, 3309, 6, 5, 4, 4}, 87 => {2592, 4896, 4627, 8, 7, 2, 3}} %}
  {% dsa = "Beryl::Crypto::V1::MLDSA#{size}".id %}

  describe {{ dsa }} do
    it "has the sizes of FIPS 204 for ML-DSA-{{ size }}" do
      {{ dsa }}::VERIFICATION_KEY_SIZE.should eq({{ sizes[0] }})
      {{ dsa }}::SIGNING_KEY_SIZE.should eq({{ sizes[1] }})
      {{ dsa }}::SIGNATURE_SIZE.should eq({{ sizes[2] }})
      key = {{ dsa }}::SigningKey.generate
      key.to_slice.size.should eq({{ sizes[1] }})
      key.verification_key.to_slice.size.should eq({{ sizes[0] }})
      key.sign("message").size.should eq({{ sizes[2] }})
    end

    it "verifies its own signatures, for 25 keys, with and without a context" do
      25.times do
        key = {{ dsa }}::SigningKey.generate
        verification_key = {{ dsa }}::VerificationKey.new(key.verification_key.to_slice)
        message = Random::Secure.random_bytes(Random::Secure.rand(0..300))
        context = Random::Secure.random_bytes(Random::Secure.rand(0..255))
        verification_key.verify(message, key.sign(message)).should be_true
        verification_key.verify(message, key.sign(message, context), context).should be_true
      end
    end

    it "refuses a signature of another message, under another context or key" do
      key = {{ dsa }}::SigningKey.generate
      signature = key.sign("message", "context".to_slice)
      key.verification_key.verify("message", signature, "context".to_slice).should be_true
      key.verification_key.verify("messagf", signature, "context".to_slice).should be_false
      key.verification_key.verify("message", signature, "contexu".to_slice).should be_false
      key.verification_key.verify("message", signature).should be_false
      {{ dsa }}::SigningKey.generate.verification_key.verify("message", signature, "context".to_slice).should be_false
    end

    it "refuses a signature with any one bit flipped, at 200 random positions" do
      key = {{ dsa }}::SigningKey.generate
      signature = key.sign("message")
      200.times do
        altered = signature.dup
        position = Random::Secure.rand(altered.size)
        altered[position] ^= 1_u8 << Random::Secure.rand(8)
        key.verification_key.verify("message", altered).should be_false
      end
    end

    it "refuses a signature of the wrong size and a context longer than 255 bytes" do
      key = {{ dsa }}::SigningKey.generate
      signature = key.sign("message")
      key.verification_key.verify("message", signature[0, signature.size - 1]).should be_false
      key.verification_key.verify("message", signature + Bytes[0]).should be_false
      key.verification_key.verify("message", Bytes.empty).should be_false
      key.verification_key.verify("message", signature, Bytes.new(256)).should be_false
      expect_raises(Beryl::Crypto::ContextTooLong) { key.sign("message", Bytes.new(256)) }
      key.verification_key.verify("message", key.sign("message", Bytes.new(255)), Bytes.new(255)).should be_true
    end

    it "signs differently each time (hedged) and the same with the same randomness" do
      key = {{ dsa }}::SigningKey.generate
      key.sign("message").should_not eq(key.sign("message"))
      key.sign_with_randomness_for_vectors("message", Bytes.empty, Bytes.new(32)).should eq(key.sign_with_randomness_for_vectors("message", Bytes.empty, Bytes.new(32)))
      expect_raises(Beryl::Crypto::KeySizeMismatch, /\AML-DSA signing randomness is 32 bytes, not 31\z/) do
        key.sign_with_randomness_for_vectors("message", Bytes.empty, Bytes.new(31))
      end
      expect_raises(Beryl::Crypto::KeySizeMismatch, /\AML-DSA signing randomness is 32 bytes, not 33\z/) do
        key.sign_with_randomness_for_vectors("message", Bytes.empty, Bytes.new(33))
      end
    end

    it "keeps the seed of a generated key, and none for a key read from its expanded form" do
      key = {{ dsa }}::SigningKey.generate
      seed = key.seed
      raise "a generated key has no seed" unless seed
      seed.size.should eq(32)
      {{ dsa }}::SigningKey.from_seed(seed).to_slice.should eq(key.to_slice)
      copy = {{ dsa }}::SigningKey.new(key.to_slice)
      copy.seed.should be_nil
      copy.verification_key.should eq(key.verification_key)
      key.verification_key.verify("message", copy.sign("message")).should be_true
      expect_raises(Beryl::Crypto::KeySizeMismatch, /\Aan ML-DSA seed is 32 bytes, not 31\z/) do
        {{ dsa }}::SigningKey.from_seed(Bytes.new(31))
      end
      expect_raises(Beryl::Crypto::KeySizeMismatch, /\Aan ML-DSA seed is 32 bytes, not 33\z/) do
        {{ dsa }}::SigningKey.from_seed(Bytes.new(33))
      end
    end

    it "refuses keys of the wrong size, and a private key whose parts disagree" do
      key = {{ dsa }}::SigningKey.from_seed(Bytes.new(32, 7_u8))
      expanded = key.to_slice
      {{ dsa }}::SigningKey.new(expanded).to_slice.should eq(expanded)
      expect_raises(Beryl::Crypto::InvalidPublicKey, /\Aan ML-DSA-{{ size }} public key is {{ sizes[0] }} bytes, not {{ sizes[0] - 1 }}\z/) do
        {{ dsa }}::VerificationKey.new(Bytes.new({{ sizes[0] }} - 1))
      end
      expect_raises(Beryl::Crypto::InvalidPublicKey, /\Aan ML-DSA-{{ size }} public key is {{ sizes[0] }} bytes, not {{ sizes[0] + 1 }}\z/) do
        {{ dsa }}::VerificationKey.new(Bytes.new({{ sizes[0] }} + 1))
      end
      expect_raises(Beryl::Crypto::InvalidPrivateKey, /\Aan ML-DSA-{{ size }} private key is {{ sizes[1] }} bytes, not {{ sizes[1] - 1 }}\z/) do
        {{ dsa }}::SigningKey.new(expanded[0, expanded.size - 1])
      end
      expect_raises(Beryl::Crypto::InvalidPrivateKey, /\Aan ML-DSA-{{ size }} private key is {{ sizes[1] }} bytes, not {{ sizes[1] + 1 }}\z/) do
        {{ dsa }}::SigningKey.new(expanded + Bytes[0])
      end
      # tr, at bytes 64...128.
      altered = expanded.dup
      altered[64] ^= 1_u8
      expect_raises(Beryl::Crypto::InvalidPrivateKey, /\Athis ML-DSA-{{ size }} private key's t₀ or tr does not match its ρ, s₁ and s₂\z/) do
        {{ dsa }}::SigningKey.new(altered)
      end
      # The last byte of t₀.
      altered = expanded.dup
      altered[altered.size - 1] ^= 1_u8
      expect_raises(Beryl::Crypto::InvalidPrivateKey, /\Athis ML-DSA-{{ size }} private key's t₀ or tr does not match its ρ, s₁ and s₂\z/) do
        {{ dsa }}::SigningKey.new(altered)
      end

      # s₁ and s₂ packed coefficient boundaries (FIPS 204 §7.2): packed η - s
      # must be in 0..2η; 2η + 1 and the field's top fail the range check.
      rows = {{ sizes[3] }}
      columns = {{ sizes[4] }}
      eta = {{ sizes[5] }}
      eta_bit_count = {{ sizes[6] }}
      packed_mask = ((1 << eta_bit_count) - 1).to_u8
      secret_polynomial_bytesize = 32 * eta_bit_count
      first_secret_offset = 128
      second_secret_offset = first_secret_offset + columns * secret_polynomial_bytesize

      # Verify this valid key itself carries both extreme coefficients (+η and -η)
      # in both s₁ and s₂, proving packed 0 and packed 2η are accepted in valid keys.
      first_secret = Slice(Int32).new(columns * 256)
      columns.times do |index|
        Ring.unpack_offset(first_secret.to_unsafe + index * 256, expanded[first_secret_offset + index * secret_polynomial_bytesize, secret_polynomial_bytesize], eta_bit_count, eta)
      end
      second_secret = Slice(Int32).new(rows * 256)
      rows.times do |index|
        Ring.unpack_offset(second_secret.to_unsafe + index * 256, expanded[second_secret_offset + index * secret_polynomial_bytesize, secret_polynomial_bytesize], eta_bit_count, eta)
      end
      first_secret.includes?(eta).should be_true
      first_secret.includes?(-eta).should be_true
      second_secret.includes?(eta).should be_true
      second_secret.includes?(-eta).should be_true

      range_error = /\Athis ML-DSA-{{ size }} private key holds a coefficient of s₁ or s₂ outside −η\.\.η\z/
      consistency_error = /\Athis ML-DSA-{{ size }} private key's t₀ or tr does not match its ρ, s₁ and s₂\z/

      {first_secret_offset, second_secret_offset}.each do |secret_offset|
        original_packed = expanded[secret_offset] & packed_mask

        # Packed 0 (s = +η) and packed 2η (s = -η) pass the range check
        # (succeeding if unchanged, or reaching the t₀/tr consistency check if changed).
        {0_u8, (2 * eta).to_u8}.each do |packed_value|
          candidate = expanded.dup
          candidate[secret_offset] = (candidate[secret_offset] & ~packed_mask) | packed_value
          if packed_value == original_packed
            {{ dsa }}::SigningKey.new(candidate).to_slice.should eq(expanded)
          else
            expect_raises(Beryl::Crypto::InvalidPrivateKey, consistency_error) do
              {{ dsa }}::SigningKey.new(candidate)
            end
          end
        end

        # One step outside (2η + 1) and the field's top (2^eta_bit_count - 1) fail the range check.
        {(2 * eta + 1).to_u8, packed_mask}.each do |packed_value|
          candidate = expanded.dup
          candidate[secret_offset] = (candidate[secret_offset] & ~packed_mask) | packed_value
          expect_raises(Beryl::Crypto::InvalidPrivateKey, range_error) do
            {{ dsa }}::SigningKey.new(candidate)
          end
        end
      end
    end

    it "holds no secret and refuses to sign after it is wiped" do
      key = {{ dsa }}::SigningKey.generate
      verification_key = key.verification_key.to_slice
      key.wipe
      key.seed.should be_nil
      key.to_slice.all?(&.zero?).should be_true
      key.verification_key.to_slice.should eq(verification_key)
      expect_raises(Beryl::Crypto::KeyWiped) { key.sign("message") }
    end
  end
{% end %}
