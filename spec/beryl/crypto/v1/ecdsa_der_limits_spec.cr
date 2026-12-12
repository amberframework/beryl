require "../../../spec_helper"
require "big"

private def der_sequence(content : Bytes) : Bytes
  result = Bytes.new(2 + content.size)
  result[0] = 0x30_u8
  result[1] = content.size.to_u8
  content.copy_to(result[2, content.size])
  result
end

private def der_integer_raw(content : Bytes) : Bytes
  result = Bytes.new(2 + content.size)
  result[0] = 0x02_u8
  result[1] = content.size.to_u8
  content.copy_to(result[2, content.size])
  result
end

private def concat_bytes(first : Bytes, second : Bytes) : Bytes
  result = Bytes.new(first.size + second.size)
  first.copy_to(result)
  second.copy_to(result[first.size, second.size])
  result
end

private def big_endian_padded(value : BigInt, bytesize : Int32) : Bytes
  hex = value.to_s(16)
  hex = "0" * (bytesize * 2 - hex.bytesize) + hex
  hex.hexbytes
end

private def p256_high_bit_fixture : {Beryl::Crypto::V1::P256::PublicKey, String, Bytes, Bytes, Bytes}
  private_key = Beryl::Crypto::V1::P256::PrivateKey.new(Bytes.new(32) { |index| index == 31 ? 7_u8 : 0_u8 })
  public_key = private_key.public_key

  0.upto(100) do |attempt|
    candidate_message = "high-bit-#{attempt}"
    fixed = private_key.sign(candidate_message, format: Beryl::Crypto::V1::SignatureFormat::FixedWidth)
    if fixed[0] >= 0x80_u8 && fixed[32] >= 0x80_u8
      der = private_key.sign(candidate_message, format: Beryl::Crypto::V1::SignatureFormat::DER)
      return {public_key, candidate_message, der, fixed[0, 32], fixed[32, 32]}
    end
  end

  fail "failed to build high-bit P-256 signature"
end

private def p256_low_bit_fixture : {Beryl::Crypto::V1::P256::PublicKey, String, Bytes, Bytes, Bytes}
  private_key = Beryl::Crypto::V1::P256::PrivateKey.new(Bytes.new(32) { |index| index == 31 ? 7_u8 : 0_u8 })
  public_key = private_key.public_key

  0.upto(100) do |attempt|
    candidate_message = "low-bit-#{attempt}"
    fixed = private_key.sign(candidate_message, format: Beryl::Crypto::V1::SignatureFormat::FixedWidth)
    if fixed[0] > 0x00_u8 && fixed[0] < 0x80_u8
      der = private_key.sign(candidate_message, format: Beryl::Crypto::V1::SignatureFormat::DER)
      return {public_key, candidate_message, der, fixed[0, 32], fixed[32, 32]}
    end
  end

  fail "failed to build low-bit P-256 signature"
end

private def build_p384_signature(message : String) : {Beryl::Crypto::V1::P384::PublicKey, Bytes, Bytes, Bytes}
  order = BigInt.new(Beryl::Crypto::V1::P384::Arithmetic::GROUP_ORDER.hexstring, 16)
  private_scalar = BigInt.new(7)
  public_point = Beryl::Crypto::V1::P384::Arithmetic.multiply_generator(big_endian_padded(private_scalar, 48))
  public_key = Beryl::Crypto::V1::P384::PublicKey.new(Beryl::Crypto::V1::P384::Arithmetic.encode_uncompressed(public_point))

  # With k = 1, R = G (whose x-coordinate starts with 0xaa >= 0x80).
  nonce_point = Beryl::Crypto::V1::P384::Arithmetic.multiply_generator(big_endian_padded(BigInt.new(1), 48))
  nonce_encoded = Beryl::Crypto::V1::P384::Arithmetic.encode_uncompressed(nonce_point)
  r = BigInt.new(nonce_encoded[1, 48].hexstring, 16) % order
  digest = BigInt.new(Beryl::Crypto::V1::SHA384.digest(message).hexstring, 16)
  s = (digest + r * private_scalar) % order

  r_bytes = big_endian_padded(r, 48)
  s_bytes = big_endian_padded(s, 48)
  der = Beryl::Crypto::V1::EllipticCurveSignatureEncoding.encode(r_bytes, s_bytes, Beryl::Crypto::V1::SignatureFormat::DER)
  {public_key, der, r_bytes, s_bytes}
end

private def p384_high_bit_fixture : {Beryl::Crypto::V1::P384::PublicKey, String, Bytes, Bytes, Bytes}
  0.upto(100) do |attempt|
    candidate = "p384-high-bit-#{attempt}"
    public_key, der, r_bytes, s_bytes = build_p384_signature(candidate)
    if r_bytes[0] >= 0x80_u8 && s_bytes[0] >= 0x80_u8
      return {public_key, candidate, der, r_bytes, s_bytes}
    end
  end

  fail "failed to build high-bit P-384 signature"
end

private def p384_low_s_fixture : {Beryl::Crypto::V1::P384::PublicKey, String, Bytes, Bytes, Bytes}
  0.upto(100) do |attempt|
    candidate = "p384-low-s-#{attempt}"
    public_key, der, r_bytes, s_bytes = build_p384_signature(candidate)
    if s_bytes[0] > 0x00_u8 && s_bytes[0] < 0x80_u8
      return {public_key, candidate, der, r_bytes, s_bytes}
    end
  end

  fail "failed to build low-s P-384 signature"
end

private def der_body_128_bytes : Bytes
  r_62 = concat_bytes(Bytes[0x00_u8, 0x80_u8], Bytes.new(60, 0x11_u8))
  s_62 = concat_bytes(Bytes[0x00_u8, 0x80_u8], Bytes.new(60, 0x22_u8))
  concat_bytes(der_integer_raw(r_62), der_integer_raw(s_62))
end

describe Beryl::Crypto::V1::EllipticCurveSignatureEncoding do
  describe ".decode" do
    it "decodes a strict DER ECDSA signature" do
      _public_key, _message, high_der, high_r, high_s = p256_high_bit_fixture
      decoded = Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(high_der, Beryl::Crypto::V1::SignatureFormat::DER, 32)
      decoded.should eq({high_r, high_s})
    end

    context "at the boundary" do
      it "accepts the smallest valid 1-byte INTEGER pair" do
        smallest = der_sequence(concat_bytes(der_integer_raw(Bytes[0x01_u8]), der_integer_raw(Bytes[0x01_u8])))
        decoded = Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(smallest, Beryl::Crypto::V1::SignatureFormat::DER, 32)
        decoded.should_not be_nil
      end

      it "accepts the largest 0x7F short-form SEQUENCE content" do
        # 2 + 62 + 2 + 61 = 127 bytes (with bytesize 61: 61 digits + leading 0x00 = 62, plus 61 digits).
        r_max = concat_bytes(Bytes[0x00_u8, 0x80_u8], Bytes.new(60, 0x11_u8))
        s_max = concat_bytes(Bytes[0x7f_u8], Bytes.new(60, 0x22_u8))
        seq_127 = der_sequence(concat_bytes(der_integer_raw(r_max), der_integer_raw(s_max)))
        seq_127[1].should eq(0x7f_u8)
        Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(seq_127, Beryl::Crypto::V1::SignatureFormat::DER, 61).should_not be_nil
      end
    end

    context "just past the boundary" do
      it "refuses a raw 0x80 SEQUENCE length octet followed by 128 content bytes" do
        body_128 = der_body_128_bytes
        body_128.size.should eq(128)
        raw_0x80_128 = concat_bytes(Bytes[0x30_u8, 0x80_u8], body_128)
        Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(raw_0x80_128, Beryl::Crypto::V1::SignatureFormat::DER, 61).should be_nil
      end

      it "refuses a long-form 0x81 0x80 SEQUENCE length followed by 128 content bytes" do
        body_128 = der_body_128_bytes
        body_128.size.should eq(128)
        seq_128 = concat_bytes(Bytes[0x30_u8, 0x81_u8, 0x80_u8], body_128)
        Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(seq_128, Beryl::Crypto::V1::SignatureFormat::DER, 61).should be_nil
      end

      it "refuses empty and 1-byte DER inputs" do
        Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(Bytes.empty, Beryl::Crypto::V1::SignatureFormat::DER, 32).should be_nil
        Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(Bytes[0x30_u8], Beryl::Crypto::V1::SignatureFormat::DER, 32).should be_nil
      end
    end
  end
end

describe Beryl::Crypto::V1::P256::PublicKey do
  describe "#verify" do
    it "verifies a strict P-256 DER signature with high bit clear on r" do
      public_key, low_bit_message, low_der, _low_r, _low_s = p256_low_bit_fixture
      Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(low_der, Beryl::Crypto::V1::SignatureFormat::DER, 32).should_not be_nil
      public_key.verify(low_bit_message, low_der).should be_true
    end

    context "at the boundary" do
      it "verifies a strict P-256 DER signature with 32 digits plus leading 0x00 on both r and s" do
        public_key, high_bit_message, high_der, _high_r, _high_s = p256_high_bit_fixture
        high_der.size.should eq(72) # 2 + (2 + 33) + (2 + 33)
        Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(high_der, Beryl::Crypto::V1::SignatureFormat::DER, 32).should_not be_nil
        public_key.verify(high_bit_message, high_der).should be_true
      end
    end

    context "just past the boundary" do
      it "refuses a P-256 INTEGER with 33 significant digits" do
        public_key, high_bit_message, _high_der, high_r, high_s = p256_high_bit_fixture
        r_33_digits = concat_bytes(Bytes[0x01_u8], high_r)
        s_valid = concat_bytes(Bytes[0x00_u8], high_s)
        too_wide_r = der_sequence(concat_bytes(der_integer_raw(r_33_digits), der_integer_raw(s_valid)))
        public_key.verify(high_bit_message, too_wide_r).should be_false
        Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(too_wide_r, Beryl::Crypto::V1::SignatureFormat::DER, 32).should be_nil
      end

      it "refuses a zero-length P-256 INTEGER" do
        public_key, high_bit_message, _high_der, _high_r, high_s = p256_high_bit_fixture
        s_valid = concat_bytes(Bytes[0x00_u8], high_s)
        zero_len_int = der_sequence(concat_bytes(der_integer_raw(Bytes.empty), der_integer_raw(s_valid)))
        public_key.verify(high_bit_message, zero_len_int).should be_false
        Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(zero_len_int, Beryl::Crypto::V1::SignatureFormat::DER, 32).should be_nil
      end

      it "refuses a negative P-256 INTEGER missing its leading 0x00" do
        public_key, high_bit_message, _high_der, high_r, high_s = p256_high_bit_fixture
        s_valid = concat_bytes(Bytes[0x00_u8], high_s)
        negative_r = der_sequence(concat_bytes(der_integer_raw(high_r), der_integer_raw(s_valid)))
        public_key.verify(high_bit_message, negative_r).should be_false
        Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(negative_r, Beryl::Crypto::V1::SignatureFormat::DER, 32).should be_nil
      end

      it "refuses a non-minimal P-256 INTEGER with an unneeded leading 0x00" do
        public_key, low_bit_message, _low_der, low_r, low_s = p256_low_bit_fixture
        low_s_encoded = low_s[0] >= 0x80_u8 ? concat_bytes(Bytes[0x00_u8], low_s) : low_s
        non_minimal_r = der_sequence(concat_bytes(der_integer_raw(concat_bytes(Bytes[0x00_u8], low_r)), der_integer_raw(low_s_encoded)))
        public_key.verify(low_bit_message, non_minimal_r).should be_false
        Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(non_minimal_r, Beryl::Crypto::V1::SignatureFormat::DER, 32).should be_nil
      end

      it "refuses a P-256 SEQUENCE with long-form length 0x81" do
        public_key, high_bit_message, high_der, _high_r, _high_s = p256_high_bit_fixture
        long_form_seq = Bytes.new(high_der.size + 1)
        long_form_seq[0] = 0x30_u8
        long_form_seq[1] = 0x81_u8
        long_form_seq[2] = high_der[1]
        high_der[2, high_der.size - 2].copy_to(long_form_seq[3, high_der.size - 2])
        public_key.verify(high_bit_message, long_form_seq).should be_false
        Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(long_form_seq, Beryl::Crypto::V1::SignatureFormat::DER, 32).should be_nil
      end

      it "refuses a P-256 SEQUENCE with indefinite length 0x80" do
        public_key, high_bit_message, high_der, _high_r, _high_s = p256_high_bit_fixture
        indefinite_seq = high_der.dup
        indefinite_seq[1] = 0x80_u8
        public_key.verify(high_bit_message, indefinite_seq).should be_false
        Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(indefinite_seq, Beryl::Crypto::V1::SignatureFormat::DER, 32).should be_nil
      end

      it "refuses a P-256 SEQUENCE whose length is one more than its content" do
        public_key, high_bit_message, high_der, _high_r, _high_s = p256_high_bit_fixture
        length_plus_one = high_der.dup
        length_plus_one[1] = (high_der[1].to_i32 + 1).to_u8
        public_key.verify(high_bit_message, length_plus_one).should be_false
        Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(length_plus_one, Beryl::Crypto::V1::SignatureFormat::DER, 32).should be_nil
      end

      it "refuses a P-256 SEQUENCE whose length is one less than its content" do
        public_key, high_bit_message, high_der, _high_r, _high_s = p256_high_bit_fixture
        with_trailing = concat_bytes(high_der, Bytes[0x00_u8])
        public_key.verify(high_bit_message, with_trailing).should be_false
        Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(with_trailing, Beryl::Crypto::V1::SignatureFormat::DER, 32).should be_nil
      end

      it "refuses a trailing byte inside a P-256 SEQUENCE after the second INTEGER" do
        public_key, high_bit_message, high_der, _high_r, _high_s = p256_high_bit_fixture
        trailing_inside = der_sequence(concat_bytes(high_der[2, high_der.size - 2], Bytes[0x00_u8]))
        public_key.verify(high_bit_message, trailing_inside).should be_false
        Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(trailing_inside, Beryl::Crypto::V1::SignatureFormat::DER, 32).should be_nil
      end

      it "refuses a P-256 INTEGER with long-form length 0x81" do
        public_key, high_bit_message, high_der, _high_r, _high_s = p256_high_bit_fixture
        long_int_content = Bytes.new(high_der.size - 2 + 1)
        long_int_content[0] = 0x02_u8
        long_int_content[1] = 0x81_u8
        long_int_content[2] = high_der[3]
        high_der[4, high_der.size - 4].copy_to(long_int_content[3, high_der.size - 4])
        long_int_seq = der_sequence(long_int_content)
        public_key.verify(high_bit_message, long_int_seq).should be_false
        Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(long_int_seq, Beryl::Crypto::V1::SignatureFormat::DER, 32).should be_nil
      end

      it "refuses empty and 1-byte P-256 DER inputs" do
        public_key, high_bit_message, _high_der, _high_r, _high_s = p256_high_bit_fixture
        public_key.verify(high_bit_message, Bytes.empty).should be_false
        Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(Bytes.empty, Beryl::Crypto::V1::SignatureFormat::DER, 32).should be_nil
        public_key.verify(high_bit_message, Bytes[0x30_u8]).should be_false
        Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(Bytes[0x30_u8], Beryl::Crypto::V1::SignatureFormat::DER, 32).should be_nil
      end
    end
  end
end

describe Beryl::Crypto::V1::P384::PublicKey do
  describe "#verify" do
    it "verifies a strict P-384 DER signature with high bit clear on s" do
      key, message, der, _r_bytes, _s_bytes = p384_low_s_fixture
      der.size.should eq(103) # 2 + (2 + 49) + (2 + 48)
      Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(der, Beryl::Crypto::V1::SignatureFormat::DER, 48).should_not be_nil
      key.verify(message, der).should be_true
    end

    context "at the boundary" do
      it "verifies a strict P-384 DER signature with 48 digits plus leading 0x00 on both r and s" do
        key, message, der, _r_bytes, _s_bytes = p384_high_bit_fixture
        der.size.should eq(104) # 2 + (2 + 49) + (2 + 49)
        Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(der, Beryl::Crypto::V1::SignatureFormat::DER, 48).should_not be_nil
        key.verify(message, der).should be_true
      end
    end

    context "just past the boundary" do
      it "refuses a P-384 INTEGER with 49 significant digits" do
        key, message, _der, r_bytes, s_bytes = p384_high_bit_fixture
        r_49_digits = concat_bytes(Bytes[0x01_u8], r_bytes)
        s_49_with_zero = concat_bytes(Bytes[0x00_u8], s_bytes)
        too_wide_p384 = der_sequence(concat_bytes(der_integer_raw(r_49_digits), der_integer_raw(s_49_with_zero)))
        key.verify(message, too_wide_p384).should be_false
        Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(too_wide_p384, Beryl::Crypto::V1::SignatureFormat::DER, 48).should be_nil
      end

      it "refuses a zero-length P-384 INTEGER" do
        key, message, _der, _r_bytes, s_bytes = p384_high_bit_fixture
        s_49_with_zero = concat_bytes(Bytes[0x00_u8], s_bytes)
        zero_int = der_sequence(concat_bytes(der_integer_raw(Bytes.empty), der_integer_raw(s_49_with_zero)))
        key.verify(message, zero_int).should be_false
        Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(zero_int, Beryl::Crypto::V1::SignatureFormat::DER, 48).should be_nil
      end

      it "refuses a negative P-384 INTEGER missing its leading 0x00" do
        key, message, _der, r_bytes, s_bytes = p384_high_bit_fixture
        s_49_with_zero = concat_bytes(Bytes[0x00_u8], s_bytes)
        negative_r = der_sequence(concat_bytes(der_integer_raw(r_bytes), der_integer_raw(s_49_with_zero)))
        key.verify(message, negative_r).should be_false
        Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(negative_r, Beryl::Crypto::V1::SignatureFormat::DER, 48).should be_nil
      end

      it "refuses a trailing byte after a P-384 SEQUENCE" do
        key, message, der, _r_bytes, _s_bytes = p384_high_bit_fixture
        trailing = concat_bytes(der, Bytes[0x00_u8])
        key.verify(message, trailing).should be_false
        Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(trailing, Beryl::Crypto::V1::SignatureFormat::DER, 48).should be_nil
      end
    end
  end
end
