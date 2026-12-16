require "../../../spec_helper"
require "big"

private def big_endian_bytes(value : BigInt, bytesize : Int32) : Bytes
  hex = value.to_s(16)
  hex = "0" * (bytesize * 2 - hex.bytesize) + hex
  hex.hexbytes
end

private def make_valid_p384_fixed_width_signature(message : String) : {Beryl::Crypto::V1::P384::PublicKey, Bytes}
  order = BigInt.new(Beryl::Crypto::V1::P384::Arithmetic::GROUP_ORDER.hexstring, 16)
  private_scalar = BigInt.new(7)
  public_point = Beryl::Crypto::V1::P384::Arithmetic.multiply_generator(big_endian_bytes(private_scalar, 48))
  public_key = Beryl::Crypto::V1::P384::PublicKey.new(Beryl::Crypto::V1::P384::Arithmetic.encode_uncompressed(public_point))

  # With nonce k = 1, R = G, r = G.x mod n and k^-1 = 1, so s = (z + r * d) mod n.
  nonce_point = Beryl::Crypto::V1::P384::Arithmetic.multiply_generator(big_endian_bytes(BigInt.new(1), 48))
  nonce_encoded = Beryl::Crypto::V1::P384::Arithmetic.encode_uncompressed(nonce_point)
  r = BigInt.new(nonce_encoded[1, 48].hexstring, 16) % order
  digest = BigInt.new(Beryl::Crypto::V1::SHA384.digest(message).hexstring, 16)
  s = (digest + r * private_scalar) % order

  signature = Bytes.new(96)
  big_endian_bytes(r, 48).copy_to(signature[0, 48])
  big_endian_bytes(s, 48).copy_to(signature[48, 48])
  {public_key, signature}
end

describe Beryl::Crypto::V1::EllipticCurveSignatureEncoding do
  describe ".decode" do
    it "accepts exact 64-byte P-256 signatures in verify and decode" do
      private_key = Beryl::Crypto::V1::P256::PrivateKey.generate
      public_key = private_key.public_key
      signature = private_key.sign("p256 fixed width", format: Beryl::Crypto::V1::SignatureFormat::FixedWidth)
      signature.size.should eq(64)

      public_key.verify("p256 fixed width", signature, format: Beryl::Crypto::V1::SignatureFormat::FixedWidth).should be_true
      Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(
        signature, Beryl::Crypto::V1::SignatureFormat::FixedWidth, 32
      ).should_not be_nil
    end

    it "accepts exact 96-byte P-384 signatures in verify and decode" do
      public_key, signature = make_valid_p384_fixed_width_signature("p384 fixed width")
      signature.size.should eq(96)

      public_key.verify("p384 fixed width", signature, format: Beryl::Crypto::V1::SignatureFormat::FixedWidth).should be_true
      Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(
        signature, Beryl::Crypto::V1::SignatureFormat::FixedWidth, 48
      ).should_not be_nil
    end

    context "at the boundary: exact 64-byte P-256 and 96-byte P-384 fixed-width signatures" do
      it "decodes r and s slices of 32 bytes for P-256 and 48 bytes for P-384" do
        private_key = Beryl::Crypto::V1::P256::PrivateKey.generate
        p256_sig = private_key.sign("p256 boundary", format: Beryl::Crypto::V1::SignatureFormat::FixedWidth)
        decoded_p256 = Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(
          p256_sig, Beryl::Crypto::V1::SignatureFormat::FixedWidth, 32
        )
        decoded_p256.should_not be_nil
        if pair = decoded_p256
          pair[0].size.should eq(32)
          pair[1].size.should eq(32)
        end

        _, p384_sig = make_valid_p384_fixed_width_signature("p384 boundary")
        decoded_p384 = Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(
          p384_sig, Beryl::Crypto::V1::SignatureFormat::FixedWidth, 48
        )
        decoded_p384.should_not be_nil
        if pair = decoded_p384
          pair[0].size.should eq(48)
          pair[1].size.should eq(48)
        end
      end
    end

    context "just past the boundary: P-256 (0, 63, 65 bytes) and P-384 (0, 95, 97 bytes)" do
      it "refuses 0-byte and 63-byte signatures in both verify and decode" do
        private_key = Beryl::Crypto::V1::P256::PrivateKey.generate
        public_key = private_key.public_key
        signature = private_key.sign("p256 fixed width", format: Beryl::Crypto::V1::SignatureFormat::FixedWidth)

        {Bytes.empty, signature[0, 63]}.each do |short_signature|
          public_key.verify("p256 fixed width", short_signature, format: Beryl::Crypto::V1::SignatureFormat::FixedWidth).should be_false
          Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(
            short_signature, Beryl::Crypto::V1::SignatureFormat::FixedWidth, 32
          ).should be_nil
        end
      end

      it "refuses 65-byte signatures with a trailing or leading extra byte in both verify and decode" do
        private_key = Beryl::Crypto::V1::P256::PrivateKey.generate
        public_key = private_key.public_key
        signature = private_key.sign("p256 fixed width", format: Beryl::Crypto::V1::SignatureFormat::FixedWidth)

        trailing_signature = Bytes.new(65)
        signature.copy_to(trailing_signature)
        leading_signature = Bytes.new(65)
        signature.copy_to(leading_signature[1, 64])

        {trailing_signature, leading_signature}.each do |oversized_signature|
          public_key.verify("p256 fixed width", oversized_signature, format: Beryl::Crypto::V1::SignatureFormat::FixedWidth).should be_false
          Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(
            oversized_signature, Beryl::Crypto::V1::SignatureFormat::FixedWidth, 32
          ).should be_nil
        end
      end

      it "refuses 0-byte and 95-byte signatures in both verify and decode" do
        public_key, signature = make_valid_p384_fixed_width_signature("p384 fixed width")

        {Bytes.empty, signature[0, 95]}.each do |short_signature|
          public_key.verify("p384 fixed width", short_signature, format: Beryl::Crypto::V1::SignatureFormat::FixedWidth).should be_false
          Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(
            short_signature, Beryl::Crypto::V1::SignatureFormat::FixedWidth, 48
          ).should be_nil
        end
      end

      it "refuses 97-byte signatures with a trailing or leading extra byte in both verify and decode" do
        public_key, signature = make_valid_p384_fixed_width_signature("p384 fixed width")

        trailing_signature = Bytes.new(97)
        signature.copy_to(trailing_signature)
        leading_signature = Bytes.new(97)
        signature.copy_to(leading_signature[1, 96])

        {trailing_signature, leading_signature}.each do |oversized_signature|
          public_key.verify("p384 fixed width", oversized_signature, format: Beryl::Crypto::V1::SignatureFormat::FixedWidth).should be_false
          Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(
            oversized_signature, Beryl::Crypto::V1::SignatureFormat::FixedWidth, 48
          ).should be_nil
        end
      end
    end
  end
end
