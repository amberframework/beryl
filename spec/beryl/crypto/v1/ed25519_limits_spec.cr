require "../../../spec_helper"

describe Beryl::Crypto::V1::Ed25519::VerificationKey do
  describe ".new" do
    it "accepts a valid 32-byte public key and verifies a signature" do
      signing_key = Beryl::Crypto::V1::Ed25519::SigningKey.generate
      public_bytes = signing_key.verification_key.to_slice
      public_bytes.size.should eq(32)

      decoded = Beryl::Crypto::V1::Ed25519::VerificationKey.new(public_bytes)
      signature = signing_key.sign("rfc 8032")
      decoded.verify("rfc 8032", signature).should be_true
    end

    context "at the boundary: y in [0, p - 1]" do
      it "accepts public key y = 0, y = 1, and y = p - 1 with sign bit 0" do
        # y = 0 (order-4 point (sqrt(-1), 0)); smallest 255-bit encoding
        y_zero = Bytes.new(32, 0x00_u8)
        Beryl::Crypto::V1::Ed25519::VerificationKey.new(y_zero).to_slice.should eq(y_zero)

        # y = 1 (identity point (0, 1))
        y_one = Bytes.new(32, 0x00_u8)
        y_one[0] = 0x01_u8
        Beryl::Crypto::V1::Ed25519::VerificationKey.new(y_one).to_slice.should eq(y_one)

        # y = p - 1 = 2^255 - 20 (point (0, -1))
        y_p_minus_one = Bytes.new(32, 0xff_u8)
        y_p_minus_one[0] = 0xec_u8
        y_p_minus_one[31] = 0x7f_u8
        Beryl::Crypto::V1::Ed25519::VerificationKey.new(y_p_minus_one).to_slice.should eq(y_p_minus_one)
      end
    end

    context "just past the boundary: wrong key length, y >= p, or x = 0 with sign bit set" do
      it "refuses 0, 31, and 33-byte public keys with InvalidPublicKey and exact message" do
        {0, 31, 33}.each do |bad_size|
          error = expect_raises(Beryl::Crypto::InvalidPublicKey) do
            Beryl::Crypto::V1::Ed25519::VerificationKey.new(Bytes.new(bad_size, 0x01_u8))
          end
          error.message.should eq("an Ed25519 public key is 32 bytes, not #{bad_size}")
        end
      end

      it "refuses y = p, y = p + 1, and x = 0 with sign bit set with InvalidPublicKey and exact message" do
        y_one_with_sign = Bytes.new(32, 0x00_u8)
        y_one_with_sign[0] = 0x01_u8
        y_one_with_sign[31] = 0x80_u8
        error = expect_raises(Beryl::Crypto::InvalidPublicKey) do
          Beryl::Crypto::V1::Ed25519::VerificationKey.new(y_one_with_sign)
        end
        error.message.should eq("the bytes do not encode an Ed25519 public key")

        y_p_minus_one_with_sign = Bytes.new(32, 0xff_u8)
        y_p_minus_one_with_sign[0] = 0xec_u8
        y_p_minus_one_with_sign[31] = 0xff_u8
        error = expect_raises(Beryl::Crypto::InvalidPublicKey) do
          Beryl::Crypto::V1::Ed25519::VerificationKey.new(y_p_minus_one_with_sign)
        end
        error.message.should eq("the bytes do not encode an Ed25519 public key")

        # y = p = 2^255 - 19 (one step above p - 1), both sign bits refused
        y_p = Bytes.new(32, 0xff_u8)
        y_p[0] = 0xed_u8
        y_p[31] = 0x7f_u8
        error = expect_raises(Beryl::Crypto::InvalidPublicKey) do
          Beryl::Crypto::V1::Ed25519::VerificationKey.new(y_p)
        end
        error.message.should eq("the bytes do not encode an Ed25519 public key")

        y_p_with_sign = y_p.dup
        y_p_with_sign[31] = 0xff_u8
        error = expect_raises(Beryl::Crypto::InvalidPublicKey) do
          Beryl::Crypto::V1::Ed25519::VerificationKey.new(y_p_with_sign)
        end
        error.message.should eq("the bytes do not encode an Ed25519 public key")

        # y = p + 1 = 2^255 - 18
        y_p_plus_one = Bytes.new(32, 0xff_u8)
        y_p_plus_one[0] = 0xee_u8
        y_p_plus_one[31] = 0x7f_u8
        error = expect_raises(Beryl::Crypto::InvalidPublicKey) do
          Beryl::Crypto::V1::Ed25519::VerificationKey.new(y_p_plus_one)
        end
        error.message.should eq("the bytes do not encode an Ed25519 public key")
      end
    end
  end

  describe "#verify" do
    it "verifies a canonical signature from a generated key pair" do
      signing_key = Beryl::Crypto::V1::Ed25519::SigningKey.generate
      valid_signature = signing_key.sign("message")
      signing_key.verification_key.verify("message", valid_signature).should be_true
    end

    context "at the boundary: S = 0 and S = L - 1" do
      it "accepts canonical S = 0 and S = L - 1" do
        group_order = Beryl::Crypto::V1::Edwards25519Group::GROUP_ORDER
        scalar_zero = Bytes.new(32, 0x00_u8)
        scalar_order_minus_one = group_order.dup
        scalar_order_minus_one[0] = 0xec_u8

        Beryl::Crypto::V1::Edwards25519Group::Scalar.canonical?(scalar_zero).should be_true
        Beryl::Crypto::V1::Edwards25519Group::Scalar.canonical?(scalar_order_minus_one).should be_true

        # End-to-end verify at the exact edges using A = (0, 1), where [k]A = (0, 1)
        # so [S]B = R + [k]A simplifies to [S]B = R.
        identity_encoding = Bytes.new(32, 0x00_u8)
        identity_encoding[0] = 0x01_u8
        identity_key = Beryl::Crypto::V1::Ed25519::VerificationKey.new(identity_encoding)

        signature_s_zero = Bytes.new(64)
        identity_encoding.copy_to(signature_s_zero[0, 32])
        scalar_zero.copy_to(signature_s_zero[32, 32])
        identity_key.verify("edge", signature_s_zero).should be_true

        r_order_minus_one = Beryl::Crypto::V1::Edwards25519Group.multiply_base(scalar_order_minus_one).encode
        signature_s_order_minus_one = Bytes.new(64)
        r_order_minus_one.copy_to(signature_s_order_minus_one[0, 32])
        scalar_order_minus_one.copy_to(signature_s_order_minus_one[32, 32])
        identity_key.verify("edge", signature_s_order_minus_one).should be_true
      end
    end

    context "just past the boundary: S = L, S = L + 1, and S + L" do
      it "refuses non-canonical S = L, S = L + 1, and S + L" do
        group_order = Beryl::Crypto::V1::Edwards25519Group::GROUP_ORDER
        scalar_order = group_order.dup
        scalar_order_plus_one = group_order.dup
        scalar_order_plus_one[0] = 0xee_u8

        Beryl::Crypto::V1::Edwards25519Group::Scalar.canonical?(scalar_order).should be_false
        Beryl::Crypto::V1::Edwards25519Group::Scalar.canonical?(scalar_order_plus_one).should be_false
        Beryl::Crypto::V1::Edwards25519Group::Scalar.canonical?(Bytes.new(32, 0xff_u8)).should be_false

        identity_encoding = Bytes.new(32, 0x00_u8)
        identity_encoding[0] = 0x01_u8
        identity_key = Beryl::Crypto::V1::Ed25519::VerificationKey.new(identity_encoding)

        signature_s_order = Bytes.new(64)
        identity_encoding.copy_to(signature_s_order[0, 32])
        scalar_order.copy_to(signature_s_order[32, 32])
        identity_key.verify("edge", signature_s_order).should be_false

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
        malleated = valid_signature.dup
        carry = 0
        32.times do |index|
          sum = malleated[32 + index].to_i32 + group_order[index].to_i32 + carry
          malleated[32 + index] = (sum & 0xff).to_u8
          carry = sum >> 8
        end
        signing_key.verification_key.verify("message", malleated).should be_false
      end
    end
  end
end

describe Beryl::Crypto::V1::Ed25519::SigningKey do
  describe ".new" do
    it "accepts a 32-byte private key seed and signs messages" do
      seed = Bytes.new(32) { |index| (index + 1).to_u8 }
      signing_key = Beryl::Crypto::V1::Ed25519::SigningKey.new(seed)
      signing_key.to_slice.should eq(seed)
      signature = signing_key.sign("seed test")
      signing_key.verification_key.verify("seed test", signature).should be_true
    end

    context "at the boundary: exact 32-byte all-zero and all-0xff seeds" do
      it "accepts exact 32-byte extreme seeds" do
        {Bytes.new(32, 0x00_u8), Bytes.new(32, 0xff_u8)}.each do |seed|
          signing_key = Beryl::Crypto::V1::Ed25519::SigningKey.new(seed)
          signing_key.to_slice.should eq(seed)
          signature = signing_key.sign("edge seed")
          signing_key.verification_key.verify("edge seed", signature).should be_true
        end
      end
    end

    context "just past the boundary: 0, 31, and 33-byte private key seeds" do
      it "refuses 0, 31, and 33-byte seeds with KeySizeMismatch and exact message" do
        {0, 31, 33}.each do |bad_size|
          error = expect_raises(Beryl::Crypto::KeySizeMismatch) do
            Beryl::Crypto::V1::Ed25519::SigningKey.new(Bytes.new(bad_size, 0x42_u8))
          end
          error.message.should eq("an Ed25519 private key is 32 bytes, not #{bad_size}")
        end
      end
    end
  end
end
