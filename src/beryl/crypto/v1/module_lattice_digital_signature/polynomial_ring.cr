require "../keccak_sponge"
require "../../secret_wiping"

module Beryl::Crypto::V1::ModuleLatticeDigitalSignature
  # :nodoc:
  #
  # Arithmetic in R_q = Z_q[X]/(X^256 + 1), q = 8,380,417, with the
  # samplers, the rounding functions and the bit packing of FIPS 204 §7.
  # The design follows the pq-crystals reference code (`ref/ntt.c`,
  # `reduce.c`, `rounding.c`, `poly.c`): a coefficient is an `Int32`,
  # products are reduced with Montgomery's method, and the rounding
  # functions are sequences of shifts, multiplications and masks, so no
  # operation on a coefficient branches or indexes memory by its value.
  #
  # The exceptions are the ones the reference code has: the matrix sampler runs on
  # the public seed ρ; the sampler of the secret vectors rejects half-bytes
  # of its own hash output, which tells nothing about the coefficients it
  # keeps; and the challenge sampler runs on c̃, which the signature
  # publishes.
  #
  # A polynomial is 256 coefficients in a row, handed around as a pointer to
  # the first.
  module PolynomialRing
    Q                 = 8_380_417
    COEFFICIENT_COUNT =       256
    # d, the number of low bits of t that the public key drops.
    DROPPED_BIT_COUNT = 13

    SHAKE128_RATE = 168
    SHAKE256_RATE = 136

    # q⁻¹ mod 2^32, by Newton's iteration: each step doubles the number of
    # correct low bits.
    Q_INVERSE = begin
      inverse = 1_u32
      5.times { inverse = inverse &* (2_u32 &- Q.to_u32 &* inverse) }
      inverse.to_i32!
    end

    # 2^32 mod q, the Montgomery factor.
    private MONTGOMERY_FACTOR = ((1_i64 << 32) % Q)

    # ζ^BitRev8(k) · 2^32 mod q for k = 0..255, ζ = 1753 (FIPS 204 §7.5 and
    # Appendix B), in Montgomery form.
    ZETAS = StaticArray(Int32, 256).new do |index|
      ((power_modulo(1753_i64, bit_reverse_8(index).to_i64) * MONTGOMERY_FACTOR) % Q).to_i32
    end

    # 2^64 / 256 mod q: the inverse transform's last factor, which divides
    # by 256 and leaves the result in Montgomery form.
    INVERSE_NTT_FACTOR = ((MONTGOMERY_FACTOR * MONTGOMERY_FACTOR % Q) * power_modulo(256_i64, Q.to_i64 - 2) % Q).to_i32

    private def self.bit_reverse_8(value : Int32) : Int32
      reversed = 0
      8.times { |bit| reversed |= ((value >> bit) & 1) << (7 - bit) }
      reversed
    end

    private def self.power_modulo(base : Int64, exponent : Int64) : Int64
      result = 1_i64
      factor = base % Q
      remaining = exponent
      while remaining > 0
        result = result * factor % Q if remaining.odd?
        factor = factor * factor % Q
        remaining >>= 1
      end
      result
    end

    # Returns r ≡ *value* · 2⁻³² (mod q) with −q < r < q, for
    # |*value*| < 2^31 · q.
    @[AlwaysInline]
    def self.montgomery_reduce(value : Int64) : Int32
      quotient = value.to_i32! &* Q_INVERSE
      ((value &- quotient.to_i64 &* Q) >> 32).to_i32!
    end

    # Returns r ≡ *value* (mod q) with −6,283,009 ≤ r ≤ 6,283,008. A value
    # whose true size is below 2^21 comes back as itself.
    @[AlwaysInline]
    def self.reduce(value : Int32) : Int32
      quotient = (value &+ (1 << 22)) >> 23
      value &- quotient &* Q
    end

    # Adds q to a negative *value*, by a mask.
    @[AlwaysInline]
    def self.add_q_if_negative(value : Int32) : Int32
      value &+ ((value >> 31) & Q)
    end

    # Returns the representative of *value* in 0...q.
    @[AlwaysInline]
    def self.canonical(value : Int32) : Int32
      add_q_if_negative(reduce(value))
    end

    # The number-theoretic transform, in place (FIPS 204 Algorithm 41). For
    # coefficients below q in absolute value, the output is below 9q.
    def self.ntt(coefficients : Pointer(Int32)) : Nil
      zeta_index = 0
      length = 128
      while length > 0
        start = 0
        while start < COEFFICIENT_COUNT
          zeta_index += 1
          zeta = ZETAS.unsafe_fetch(zeta_index).to_i64
          index = start
          while index < start + length
            product = montgomery_reduce(zeta &* coefficients[index + length])
            coefficients[index + length] = coefficients[index] &- product
            coefficients[index] = coefficients[index] &+ product
            index += 1
          end
          start += 2 * length
        end
        length >>= 1
      end
    end

    # The inverse transform, in place, times 2^32 (FIPS 204 Algorithm 42
    # with the Montgomery factor kept): applied to a product from
    # `multiply_pointwise`, it gives the plain product. For coefficients
    # below q in absolute value, so is the output.
    def self.inverse_ntt(coefficients : Pointer(Int32)) : Nil
      zeta_index = 256
      length = 1
      while length < COEFFICIENT_COUNT
        start = 0
        while start < COEFFICIENT_COUNT
          zeta_index -= 1
          zeta = -ZETAS.unsafe_fetch(zeta_index).to_i64
          index = start
          while index < start + length
            low = coefficients[index]
            coefficients[index] = low &+ coefficients[index + length]
            coefficients[index + length] = montgomery_reduce(zeta &* (low &- coefficients[index + length]))
            index += 1
          end
          start += 2 * length
        end
        length <<= 1
      end
      COEFFICIENT_COUNT.times do |index|
        coefficients[index] = montgomery_reduce(INVERSE_NTT_FACTOR.to_i64 &* coefficients[index])
      end
    end

    # Adds to *sum* the product of the NTT-domain polynomials *first* and
    # *second*, times 2⁻³².
    def self.add_pointwise_product(sum : Pointer(Int32), first : Pointer(Int32), second : Pointer(Int32)) : Nil
      COEFFICIENT_COUNT.times do |index|
        sum[index] = sum[index] &+ montgomery_reduce(first[index].to_i64 &* second[index])
      end
    end

    # Applies `reduce` to *count* coefficients.
    def self.reduce_all(coefficients : Pointer(Int32), count : Int32) : Nil
      count.times { |index| coefficients[index] = reduce(coefficients[index]) }
    end

    # Applies `canonical` to *count* coefficients.
    def self.canonical_all(coefficients : Pointer(Int32), count : Int32) : Nil
      count.times { |index| coefficients[index] = canonical(coefficients[index]) }
    end

    # Returns whether any of *count* coefficients, each reduced by `reduce`,
    # is at least *bound* in absolute value. The answer is public by the
    # time it is used (a rejected signing attempt is dropped and tells
    # nothing about the key), so the scan covers every coefficient and
    # joins the verdicts without stopping early.
    def self.any_at_least?(coefficients : Pointer(Int32), count : Int32, bound : Int32) : Bool
      is_over = 0
      count.times do |index|
        value = coefficients[index]
        # |value| without a branch on its sign.
        sign_mask = value >> 31
        magnitude = value &- (sign_mask & (value &* 2))
        is_over |= ((bound &- 1 &- magnitude) >> 31) & 1
      end
      is_over != 0
    end

    # Power2Round (FIPS 204 Algorithm 35) for *value* in 0...q: returns
    # {r1, r0} with *value* = r1 · 2^d + r0 and −2^(d−1) < r0 ≤ 2^(d−1).
    @[AlwaysInline]
    def self.power2round(value : Int32) : {Int32, Int32}
      high = (value &+ (1 << (DROPPED_BIT_COUNT - 1)) &- 1) >> DROPPED_BIT_COUNT
      {high, value &- (high << DROPPED_BIT_COUNT)}
    end

    # Decompose (FIPS 204 Algorithm 36) for *value* in 0...q: returns
    # {r1, r0} with *value* ≡ r1 · 2γ₂ + r0 and −γ₂ < r0 ≤ γ₂, except that
    # the top bucket wraps to r1 = 0 with r0 one lower. *low_order_range*
    # is γ₂: (q − 1)/88 or (q − 1)/32.
    @[AlwaysInline]
    def self.decompose(value : Int32, low_order_range : Int32) : {Int32, Int32}
      high = (value &+ 127) >> 7
      if low_order_range == (Q - 1) // 32
        high = (high &* 1025 &+ (1 << 21)) >> 22
        high &= 15
      else
        high = (high &* 11275 &+ (1 << 23)) >> 24
        high ^= ((43 &- high) >> 31) & high
      end
      low = value &- high &* 2 &* low_order_range
      low = low &- ((((Q - 1) // 2 &- low) >> 31) & Q)
      {high, low}
    end

    # UseHint (FIPS 204 Algorithm 40) for *value* in 0...q. Runs on public
    # values only (verification).
    def self.use_hint(value : Int32, hint : Int32, low_order_range : Int32) : Int32
      high, low = decompose(value, low_order_range)
      return high if hint == 0

      if low_order_range == (Q - 1) // 32
        low > 0 ? (high + 1) & 15 : (high - 1) & 15
      elsif low > 0
        high == 43 ? 0 : high + 1
      else
        high == 0 ? 43 : high - 1
      end
    end

    # Fills *coefficients* with the NTT-domain polynomial sampled from
    # SHAKE128(*rho* ‖ *column* ‖ *row*) by rejection (RejNTTPoly, FIPS 204
    # Algorithm 30). *rho* is public.
    def self.sample_ntt(coefficients : Pointer(Int32), rho : Bytes, column : UInt8, row : UInt8) : Nil
      sponge = KeccakSponge.new(SHAKE128_RATE, KeccakSponge::EXTENDABLE_OUTPUT_DOMAIN)
      sponge.absorb(rho)
      sponge.absorb(column)
      sponge.absorb(row)
      block = uninitialized UInt8[SHAKE128_RATE]
      filled = 0
      while filled < COEFFICIENT_COUNT
        sponge.squeeze(block.to_slice)
        offset = 0
        while offset < SHAKE128_RATE && filled < COEFFICIENT_COUNT
          candidate = block[offset].to_i32 | (block[offset + 1].to_i32 << 8) | ((block[offset + 2].to_i32 & 0x7f) << 16)
          if candidate < Q
            coefficients[filled] = candidate
            filled += 1
          end
          offset += 3
        end
      end
    end

    # Fills *coefficients* with values in −η..η sampled from
    # SHAKE256(*seed* ‖ *counter*) by rejection (RejBoundedPoly, FIPS 204
    # Algorithm 31). The half-bytes that are dropped are independent of the
    # ones that are kept, so how many are dropped tells nothing about the
    # coefficients.
    def self.sample_bounded(coefficients : Pointer(Int32), seed : Bytes, counter : UInt16, eta : Int32) : Nil
      sponge = KeccakSponge.new(SHAKE256_RATE, KeccakSponge::EXTENDABLE_OUTPUT_DOMAIN)
      sponge.absorb(seed)
      sponge.absorb((counter & 0xff).to_u8)
      sponge.absorb((counter >> 8).to_u8)
      block = uninitialized UInt8[SHAKE256_RATE]
      filled = 0
      while filled < COEFFICIENT_COUNT
        sponge.squeeze(block.to_slice)
        offset = 0
        while offset < SHAKE256_RATE && filled < COEFFICIENT_COUNT
          low = (block[offset] & 0x0f).to_i32
          high = (block[offset] >> 4).to_i32
          if eta == 2
            if low < 15
              coefficients[filled] = 2 - (low - ((205 * low) >> 10) * 5)
              filled += 1
            end
            if high < 15 && filled < COEFFICIENT_COUNT
              coefficients[filled] = 2 - (high - ((205 * high) >> 10) * 5)
              filled += 1
            end
          else
            if low < 9
              coefficients[filled] = 4 - low
              filled += 1
            end
            if high < 9 && filled < COEFFICIENT_COUNT
              coefficients[filled] = 4 - high
              filled += 1
            end
          end
          offset += 1
        end
      end
      SecretWiping.wipe(block.to_slice)
      sponge.wipe
    end

    # Fills *coefficients* with values in −γ₁+1..γ₁ from
    # SHAKE256(*seed* ‖ *counter*) (one polynomial of ExpandMask, FIPS 204
    # Algorithm 34). *mask_bit_count* is log₂ γ₁: 17 or 19.
    def self.sample_mask(coefficients : Pointer(Int32), seed : Bytes, counter : UInt16, mask_bit_count : Int32) : Nil
      packed_bit_count = mask_bit_count + 1
      packed = Bytes.new(32 * packed_bit_count)
      sponge = KeccakSponge.new(SHAKE256_RATE, KeccakSponge::EXTENDABLE_OUTPUT_DOMAIN)
      sponge.absorb(seed)
      sponge.absorb((counter & 0xff).to_u8)
      sponge.absorb((counter >> 8).to_u8)
      sponge.squeeze(packed)
      sponge.wipe
      unpack_offset(coefficients, packed, packed_bit_count, 1 << mask_bit_count)
      SecretWiping.wipe(packed)
    end

    # Fills *coefficients* with the challenge c: τ coefficients of ±1 and
    # the rest zero, from SHAKE256(*challenge_hash*) (SampleInBall, FIPS 204
    # Algorithm 29). *challenge_hash* is c̃, which the signature publishes.
    def self.sample_challenge(coefficients : Pointer(Int32), challenge_hash : Bytes, weight : Int32) : Nil
      sponge = KeccakSponge.new(SHAKE256_RATE, KeccakSponge::EXTENDABLE_OUTPUT_DOMAIN)
      sponge.absorb(challenge_hash)
      sign_bytes = uninitialized UInt8[8]
      sponge.squeeze(sign_bytes.to_slice)
      signs = 0_u64
      8.times { |index| signs |= sign_bytes[index].to_u64 << (8 * index) }

      COEFFICIENT_COUNT.times { |index| coefficients[index] = 0 }
      one_byte = uninitialized UInt8[1]
      (COEFFICIENT_COUNT - weight...COEFFICIENT_COUNT).each do |index|
        position = 0
        loop do
          sponge.squeeze(one_byte.to_slice)
          position = one_byte[0].to_i32
          break if position <= index
        end
        coefficients[index] = coefficients[position]
        coefficients[position] = 1 - 2 * (signs & 1).to_i32
        signs >>= 1
      end
    end

    # Writes 256 values of *bit_count* bits each, least significant bit
    # first, into *destination* (32 · *bit_count* bytes): for each
    # coefficient c, the value *offset* − c when *offset* is given (BitPack,
    # FIPS 204 Algorithm 17) and c itself otherwise (SimpleBitPack,
    # Algorithm 16).
    def self.pack(destination : Bytes, coefficients : Pointer(Int32), bit_count : Int32, offset : Int32? = nil) : Nil
      buffer = 0_u64
      buffered_bits = 0
      position = 0
      COEFFICIENT_COUNT.times do |index|
        value = offset ? offset &- coefficients[index] : coefficients[index]
        buffer |= value.to_u32!.to_u64 << buffered_bits
        buffered_bits += bit_count
        while buffered_bits >= 8
          destination.unsafe_put(position, buffer.to_u8!)
          position += 1
          buffer >>= 8
          buffered_bits -= 8
        end
      end
    end

    # Reads 256 values of *bit_count* bits each from *source* into
    # *coefficients*, as they are (SimpleBitUnpack, FIPS 204 Algorithm 18).
    def self.unpack(coefficients : Pointer(Int32), source : Bytes, bit_count : Int32) : Nil
      each_packed_value(source, bit_count) { |index, value| coefficients[index] = value }
    end

    # Reads 256 values of *bit_count* bits each from *source* and stores
    # *offset* minus each (BitUnpack, FIPS 204 Algorithm 19).
    def self.unpack_offset(coefficients : Pointer(Int32), source : Bytes, bit_count : Int32, offset : Int32) : Nil
      each_packed_value(source, bit_count) { |index, value| coefficients[index] = offset &- value }
    end

    private def self.each_packed_value(source : Bytes, bit_count : Int32, & : Int32, Int32 ->) : Nil
      buffer = 0_u64
      buffered_bits = 0
      position = 0
      mask = (1_u64 << bit_count) &- 1
      COEFFICIENT_COUNT.times do |index|
        while buffered_bits < bit_count
          buffer |= source.unsafe_fetch(position).to_u64 << buffered_bits
          position += 1
          buffered_bits += 8
        end
        yield index, (buffer & mask).to_i32
        buffer >>= bit_count
        buffered_bits -= bit_count
      end
    end

    # Overwrites *coefficients* with zeros through a call the optimizer
    # keeps.
    def self.wipe(coefficients : Slice(Int32)) : Nil
      SecretWiping.wipe(Bytes.new(coefficients.to_unsafe.as(UInt8*), coefficients.size * 4))
    end
  end
end
