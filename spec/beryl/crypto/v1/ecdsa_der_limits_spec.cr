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

describe "RFC 3279 2.2.3 strict DER ECDSA signature limits (#171)" do
  it "accepts strict P-256 DER signatures up to 32 digits + leading 0x00 and refuses every non-strict edge" do
    private_key = Beryl::Crypto::V1::P256::PrivateKey.new(Bytes.new(32) { |index| index == 31 ? 7_u8 : 0_u8 })
    public_key = private_key.public_key

    # Find a message whose valid signature has high bit set on both r and s
    # (33-byte DER INTEGERs: 0x00 + 32 digits).
    high_bit_message = ""
    high_r = Bytes.empty
    high_s = Bytes.empty
    high_der = Bytes.empty
    0.upto(100) do |attempt|
      candidate_message = "high-bit-#{attempt}"
      fixed = private_key.sign(candidate_message, format: Beryl::Crypto::V1::SignatureFormat::FixedWidth)
      if fixed[0] >= 0x80_u8 && fixed[32] >= 0x80_u8
        high_bit_message = candidate_message
        high_r = fixed[0, 32]
        high_s = fixed[32, 32]
        high_der = private_key.sign(candidate_message, format: Beryl::Crypto::V1::SignatureFormat::DER)
        break
      end
    end
    high_der.size.should eq(72) # 2 + (2 + 33) + (2 + 33)
    public_key.verify(high_bit_message, high_der).should be_true

    # Find a message whose valid signature has high bit clear on r (< 0x80).
    low_bit_message = ""
    low_r = Bytes.empty
    low_s = Bytes.empty
    low_der = Bytes.empty
    0.upto(100) do |attempt|
      candidate_message = "low-bit-#{attempt}"
      fixed = private_key.sign(candidate_message, format: Beryl::Crypto::V1::SignatureFormat::FixedWidth)
      if fixed[0] > 0x00_u8 && fixed[0] < 0x80_u8
        low_bit_message = candidate_message
        low_r = fixed[0, 32]
        low_s = fixed[32, 32]
        low_der = private_key.sign(candidate_message, format: Beryl::Crypto::V1::SignatureFormat::DER)
        break
      end
    end
    public_key.verify(low_bit_message, low_der).should be_true

    # 33 significant digits (non-zero leading byte) -> refused.
    r_33_digits = concat_bytes(Bytes[0x01_u8], high_r)
    s_valid = concat_bytes(Bytes[0x00_u8], high_s)
    too_wide_r = der_sequence(concat_bytes(der_integer_raw(r_33_digits), der_integer_raw(s_valid)))
    public_key.verify(high_bit_message, too_wide_r).should be_false
    Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(too_wide_r, Beryl::Crypto::V1::SignatureFormat::DER, 32).should be_nil

    # Zero-length INTEGER -> refused.
    zero_len_int = der_sequence(concat_bytes(der_integer_raw(Bytes.empty), der_integer_raw(s_valid)))
    public_key.verify(high_bit_message, zero_len_int).should be_false
    Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(zero_len_int, Beryl::Crypto::V1::SignatureFormat::DER, 32).should be_nil

    # Negative INTEGER (high bit set without leading 0x00) -> refused.
    negative_r = der_sequence(concat_bytes(der_integer_raw(high_r), der_integer_raw(s_valid)))
    public_key.verify(high_bit_message, negative_r).should be_false
    Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(negative_r, Beryl::Crypto::V1::SignatureFormat::DER, 32).should be_nil

    # Non-minimal INTEGER (unneeded leading 0x00 when next byte < 0x80) -> refused.
    low_s_encoded = low_s[0] >= 0x80_u8 ? concat_bytes(Bytes[0x00_u8], low_s) : low_s
    non_minimal_r = der_sequence(concat_bytes(der_integer_raw(concat_bytes(Bytes[0x00_u8], low_r)), der_integer_raw(low_s_encoded)))
    public_key.verify(low_bit_message, non_minimal_r).should be_false
    Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(non_minimal_r, Beryl::Crypto::V1::SignatureFormat::DER, 32).should be_nil

    # SEQUENCE long-form length (0x81) and indefinite length (0x80) -> refused.
    long_form_seq = Bytes.new(high_der.size + 1)
    long_form_seq[0] = 0x30_u8
    long_form_seq[1] = 0x81_u8
    long_form_seq[2] = high_der[1]
    high_der[2, high_der.size - 2].copy_to(long_form_seq[3, high_der.size - 2])
    public_key.verify(high_bit_message, long_form_seq).should be_false
    Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(long_form_seq, Beryl::Crypto::V1::SignatureFormat::DER, 32).should be_nil

    indefinite_seq = high_der.dup
    indefinite_seq[1] = 0x80_u8
    public_key.verify(high_bit_message, indefinite_seq).should be_false

    # SEQUENCE length one more than actual content -> refused.
    length_plus_one = high_der.dup
    length_plus_one[1] = (high_der[1].to_i32 + 1).to_u8
    public_key.verify(high_bit_message, length_plus_one).should be_false
    Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(length_plus_one, Beryl::Crypto::V1::SignatureFormat::DER, 32).should be_nil

    # SEQUENCE length one less than actual content (trailing byte) -> refused.
    with_trailing = concat_bytes(high_der, Bytes[0x00_u8])
    public_key.verify(high_bit_message, with_trailing).should be_false
    Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(with_trailing, Beryl::Crypto::V1::SignatureFormat::DER, 32).should be_nil

    # Trailing byte inside the SEQUENCE after the second INTEGER -> refused.
    trailing_inside = der_sequence(concat_bytes(high_der[2, high_der.size - 2], Bytes[0x00_u8]))
    public_key.verify(high_bit_message, trailing_inside).should be_false
    Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(trailing_inside, Beryl::Crypto::V1::SignatureFormat::DER, 32).should be_nil

    # Long-form INTEGER length (0x81 <len>) -> refused.
    long_int_content = Bytes.new(high_der.size - 2 + 1)
    long_int_content[0] = 0x02_u8
    long_int_content[1] = 0x81_u8
    long_int_content[2] = high_der[3]
    high_der[4, high_der.size - 4].copy_to(long_int_content[3, high_der.size - 4])
    long_int_seq = der_sequence(long_int_content)
    public_key.verify(high_bit_message, long_int_seq).should be_false
    Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(long_int_seq, Beryl::Crypto::V1::SignatureFormat::DER, 32).should be_nil

    # Empty and 1-byte inputs -> refused.
    public_key.verify(high_bit_message, Bytes.empty).should be_false
    public_key.verify(high_bit_message, Bytes[0x30_u8]).should be_false
  end

  it "accepts the smallest 1-byte INTEGER and largest 0x7F short-form SEQUENCE content, and refuses 0x80" do
    # Smallest valid DER signature encoding: two 1-byte INTEGERs (value 1).
    smallest = der_sequence(concat_bytes(der_integer_raw(Bytes[0x01_u8]), der_integer_raw(Bytes[0x01_u8])))
    decoded = Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(smallest, Beryl::Crypto::V1::SignatureFormat::DER, 32)
    decoded.should_not be_nil

    # Largest short-form SEQUENCE content length is 0x7F (127 bytes):
    # 2 + 62 + 2 + 61 = 127 bytes (with bytesize 61: 61 digits + leading 0x00 = 62, plus 61 digits).
    r_max = concat_bytes(Bytes[0x00_u8, 0x80_u8], Bytes.new(60, 0x11_u8))
    s_max = concat_bytes(Bytes[0x7f_u8], Bytes.new(60, 0x22_u8))
    seq_127 = der_sequence(concat_bytes(der_integer_raw(r_max), der_integer_raw(s_max)))
    seq_127[1].should eq(0x7f_u8)
    Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(seq_127, Beryl::Crypto::V1::SignatureFormat::DER, 61).should_not be_nil

    # One byte larger (128 bytes -> long form 0x81 0x80) is refused.
    r_62 = concat_bytes(Bytes[0x00_u8, 0x80_u8], Bytes.new(60, 0x11_u8))
    s_62 = concat_bytes(Bytes[0x00_u8, 0x80_u8], Bytes.new(60, 0x22_u8))
    body_128 = concat_bytes(der_integer_raw(r_62), der_integer_raw(s_62))
    body_128.size.should eq(128)
    seq_128 = concat_bytes(Bytes[0x30_u8, 0x81_u8, 0x80_u8], body_128)
    Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(seq_128, Beryl::Crypto::V1::SignatureFormat::DER, 61).should be_nil
  end

  it "accepts strict P-384 DER signatures with 48 digits + leading 0x00 and refuses 49 significant digits" do
    message = ""
    public_key : Beryl::Crypto::V1::P384::PublicKey? = nil
    der = Bytes.empty
    r_bytes = Bytes.empty
    s_bytes = Bytes.empty
    0.upto(100) do |attempt|
      candidate = "p384-high-bit-#{attempt}"
      pk, sig, r, s = build_p384_signature(candidate)
      if r[0] >= 0x80_u8 && s[0] >= 0x80_u8
        message = candidate
        public_key = pk
        der = sig
        r_bytes = r
        s_bytes = s
        break
      end
    end
    key = public_key || fail "failed to build high-bit P-384 signature"
    der.size.should eq(104) # 2 + (2 + 49) + (2 + 49)
    key.verify(message, der).should be_true

    # 49 significant digits (non-zero first byte) -> refused.
    r_49_digits = concat_bytes(Bytes[0x01_u8], r_bytes)
    s_49_with_zero = concat_bytes(Bytes[0x00_u8], s_bytes)
    too_wide_p384 = der_sequence(concat_bytes(der_integer_raw(r_49_digits), der_integer_raw(s_49_with_zero)))
    key.verify(message, too_wide_p384).should be_false
    Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(too_wide_p384, Beryl::Crypto::V1::SignatureFormat::DER, 48).should be_nil

    # Zero-length INTEGER, negative INTEGER, and trailing byte -> refused.
    zero_int = der_sequence(concat_bytes(der_integer_raw(Bytes.empty), der_integer_raw(s_49_with_zero)))
    key.verify(message, zero_int).should be_false

    negative_r = der_sequence(concat_bytes(der_integer_raw(r_bytes), der_integer_raw(s_49_with_zero)))
    key.verify(message, negative_r).should be_false

    trailing = concat_bytes(der, Bytes[0x00_u8])
    key.verify(message, trailing).should be_false
  end
end
