require "../../../spec_helper"

describe "Beryl::Crypto::V1::Ed25519 limits (RFC 8032)" do
  it "accepts a 32-byte public key and refuses 31, 33 and 0 bytes with InvalidPublicKey" do
    signing_key = Beryl::Crypto::V1::Ed25519::SigningKey.generate
    public_bytes = signing_key.verification_key.to_slice
    public_bytes.size.should eq(32)

    decoded = Beryl::Crypto::V1::Ed25519::VerificationKey.new(public_bytes)
    signature = signing_key.sign("rfc 8032")
    decoded.verify("rfc 8032", signature).should be_true

    {0, 31, 33}.each do |bad_size|
      expect_raises(Beryl::Crypto::InvalidPublicKey, "an Ed25519 public key is 32 bytes, not #{bad_size}") do
        Beryl::Crypto::V1::Ed25519::VerificationKey.new(Bytes.new(bad_size, 0x01_u8))
      end
    end
  end

  it "accepts public key y in [0, p - 1] (including y = 0, y = 1 and y = p - 1) and refuses y = p, y = p + 1 and x = 0 with sign bit set" do
    # y = 0 (order-4 point (sqrt(-1), 0)); smallest 255-bit encoding
    y_zero = Bytes.new(32, 0x00_u8)
    Beryl::Crypto::V1::Ed25519::VerificationKey.new(y_zero).to_slice.should eq(y_zero)

    # y = 1 (identity point (0, 1)) accepted with sign bit 0, refused with sign bit 1
    y_one = Bytes.new(32, 0x00_u8)
    y_one[0] = 0x01_u8
    Beryl::Crypto::V1::Ed25519::VerificationKey.new(y_one).to_slice.should eq(y_one)

    y_one_with_sign = y_one.dup
    y_one_with_sign[31] = 0x80_u8
    expect_raises(Beryl::Crypto::InvalidPublicKey, "the bytes do not encode an Ed25519 public key") do
      Beryl::Crypto::V1::Ed25519::VerificationKey.new(y_one_with_sign)
    end

    # y = p - 1 = 2^255 - 20 (point (0, -1)) accepted with sign bit 0, refused with sign bit 1
    y_p_minus_one = Bytes.new(32, 0xff_u8)
    y_p_minus_one[0] = 0xec_u8
    y_p_minus_one[31] = 0x7f_u8
    Beryl::Crypto::V1::Ed25519::VerificationKey.new(y_p_minus_one).to_slice.should eq(y_p_minus_one)

    y_p_minus_one_with_sign = y_p_minus_one.dup
    y_p_minus_one_with_sign[31] = 0xff_u8
    expect_raises(Beryl::Crypto::InvalidPublicKey, "the bytes do not encode an Ed25519 public key") do
      Beryl::Crypto::V1::Ed25519::VerificationKey.new(y_p_minus_one_with_sign)
    end

    # y = p = 2^255 - 19 (one step above p - 1), both sign bits refused
    y_p = Bytes.new(32, 0xff_u8)
    y_p[0] = 0xed_u8
    y_p[31] = 0x7f_u8
    expect_raises(Beryl::Crypto::InvalidPublicKey, "the bytes do not encode an Ed25519 public key") do
      Beryl::Crypto::V1::Ed25519::VerificationKey.new(y_p)
    end

    y_p_with_sign = y_p.dup
    y_p_with_sign[31] = 0xff_u8
    expect_raises(Beryl::Crypto::InvalidPublicKey, "the bytes do not encode an Ed25519 public key") do
      Beryl::Crypto::V1::Ed25519::VerificationKey.new(y_p_with_sign)
    end

    # y = p + 1 = 2^255 - 18
    y_p_plus_one = Bytes.new(32, 0xff_u8)
    y_p_plus_one[0] = 0xee_u8
    y_p_plus_one[31] = 0x7f_u8
    expect_raises(Beryl::Crypto::InvalidPublicKey, "the bytes do not encode an Ed25519 public key") do
      Beryl::Crypto::V1::Ed25519::VerificationKey.new(y_p_plus_one)
    end
  end

  it "accepts S in [0, L - 1] and refuses S = L, S = L + 1 and S + L" do
    group_order = Beryl::Crypto::V1::Edwards25519Group::GROUP_ORDER
    scalar_zero = Bytes.new(32, 0x00_u8)
    scalar_order_minus_one = group_order.dup
    scalar_order_minus_one[0] = 0xec_u8
    scalar_order = group_order.dup
    scalar_order_plus_one = group_order.dup
    scalar_order_plus_one[0] = 0xee_u8

    Beryl::Crypto::V1::Edwards25519Group::Scalar.canonical?(scalar_zero).should be_true
    Beryl::Crypto::V1::Edwards25519Group::Scalar.canonical?(scalar_order_minus_one).should be_true
    Beryl::Crypto::V1::Edwards25519Group::Scalar.canonical?(scalar_order).should be_false
    Beryl::Crypto::V1::Edwards25519Group::Scalar.canonical?(scalar_order_plus_one).should be_false
    Beryl::Crypto::V1::Edwards25519Group::Scalar.canonical?(Bytes.new(32, 0xff_u8)).should be_false

    # End-to-end verify at the exact edges using A = (0, 1), where [k]A = (0, 1)
    # so [S]B = R + [k]A simplifies to [S]B = R:
    # - S = 0 with R = (0, 1) satisfies [0]B = R and verifies (smallest valid S).
    # - S = L with R = (0, 1) also satisfies [L]B = R on the curve, yet verify
    #   returns false solely because S = L is not canonical.
    # - S = L - 1 with R = [L - 1]B verifies (largest valid S).
    # - S = L + 1 with R = [1]B satisfies [L + 1]B = R on the curve, yet verify
    #   returns false solely because S = L + 1 is not canonical.
    identity_encoding = Bytes.new(32, 0x00_u8)
    identity_encoding[0] = 0x01_u8
    identity_key = Beryl::Crypto::V1::Ed25519::VerificationKey.new(identity_encoding)

    signature_s_zero = Bytes.new(64)
    identity_encoding.copy_to(signature_s_zero[0, 32])
    scalar_zero.copy_to(signature_s_zero[32, 32])
    identity_key.verify("edge", signature_s_zero).should be_true

    signature_s_order = Bytes.new(64)
    identity_encoding.copy_to(signature_s_order[0, 32])
    scalar_order.copy_to(signature_s_order[32, 32])
    identity_key.verify("edge", signature_s_order).should be_false

    r_order_minus_one = Beryl::Crypto::V1::Edwards25519Group.multiply_base(scalar_order_minus_one).encode
    signature_s_order_minus_one = Bytes.new(64)
    r_order_minus_one.copy_to(signature_s_order_minus_one[0, 32])
    scalar_order_minus_one.copy_to(signature_s_order_minus_one[32, 32])
    identity_key.verify("edge", signature_s_order_minus_one).should be_true

    scalar_one = Bytes.new(32, 0x00_u8)
    scalar_one[0] = 0x01_u8
    r_one = Beryl::Crypto::V1::Edwards25519Group.multiply_base(scalar_one).encode
    signature_s_order_plus_one = Bytes.new(64)
    r_one.copy_to(signature_s_order_plus_one[0, 32])
    scalar_order_plus_one.copy_to(signature_s_order_plus_one[32, 32])
    identity_key.verify("edge", signature_s_order_plus_one).should be_false

    # Also assert a real signing key rejects S + L.
    signing_key = Beryl::Crypto::V1::Ed25519::SigningKey.generate
    valid_signature = signing_key.sign("message")
    signing_key.verification_key.verify("message", valid_signature).should be_true
    malleated = valid_signature.dup
    carry = 0
    32.times do |index|
      sum = malleated[32 + index].to_i32 + group_order[index].to_i32 + carry
      malleated[32 + index] = (sum & 0xff).to_u8
      carry = sum >> 8
    end
    signing_key.verification_key.verify("message", malleated).should be_false
  end

  it "accepts a 32-byte private key seed and refuses 31, 33 and 0 bytes with KeySizeMismatch" do
    seed = Bytes.new(32) { |index| (index + 1).to_u8 }
    signing_key = Beryl::Crypto::V1::Ed25519::SigningKey.new(seed)
    signing_key.to_slice.should eq(seed)
    signature = signing_key.sign("seed test")
    signing_key.verification_key.verify("seed test", signature).should be_true

    {0, 31, 33}.each do |bad_size|
      expect_raises(Beryl::Crypto::KeySizeMismatch, "an Ed25519 private key is 32 bytes, not #{bad_size}") do
        Beryl::Crypto::V1::Ed25519::SigningKey.new(Bytes.new(bad_size, 0x42_u8))
      end
    end
  end
end
