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

describe "IEEE 1363 / RFC 7518 3.4 fixed-width ECDSA signature limits" do
  it "accepts 64-byte fixed-width P-256 signatures and refuses 63, 65 and 0 bytes" do
    private_key = Beryl::Crypto::V1::P256::PrivateKey.generate
    public_key = private_key.public_key
    signature = private_key.sign("p256 fixed width", format: Beryl::Crypto::V1::SignatureFormat::FixedWidth)
    signature.size.should eq(64)

    public_key.verify("p256 fixed width", signature, format: Beryl::Crypto::V1::SignatureFormat::FixedWidth).should be_true
    Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(
      signature, Beryl::Crypto::V1::SignatureFormat::FixedWidth, 32
    ).should_not be_nil

    short_signature = signature[0, 63]
    public_key.verify("p256 fixed width", short_signature, format: Beryl::Crypto::V1::SignatureFormat::FixedWidth).should be_false
    Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(
      short_signature, Beryl::Crypto::V1::SignatureFormat::FixedWidth, 32
    ).should be_nil

    trailing_signature = Bytes.new(65)
    signature.copy_to(trailing_signature)
    public_key.verify("p256 fixed width", trailing_signature, format: Beryl::Crypto::V1::SignatureFormat::FixedWidth).should be_false
    Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(
      trailing_signature, Beryl::Crypto::V1::SignatureFormat::FixedWidth, 32
    ).should be_nil

    leading_signature = Bytes.new(65)
    signature.copy_to(leading_signature[1, 64])
    public_key.verify("p256 fixed width", leading_signature, format: Beryl::Crypto::V1::SignatureFormat::FixedWidth).should be_false

    public_key.verify("p256 fixed width", Bytes.empty, format: Beryl::Crypto::V1::SignatureFormat::FixedWidth).should be_false
    Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(
      Bytes.empty, Beryl::Crypto::V1::SignatureFormat::FixedWidth, 32
    ).should be_nil
  end

  it "accepts 96-byte fixed-width P-384 signatures and refuses 95, 97 and 0 bytes" do
    public_key, signature = make_valid_p384_fixed_width_signature("p384 fixed width")
    signature.size.should eq(96)

    public_key.verify("p384 fixed width", signature, format: Beryl::Crypto::V1::SignatureFormat::FixedWidth).should be_true
    Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(
      signature, Beryl::Crypto::V1::SignatureFormat::FixedWidth, 48
    ).should_not be_nil

    short_signature = signature[0, 95]
    public_key.verify("p384 fixed width", short_signature, format: Beryl::Crypto::V1::SignatureFormat::FixedWidth).should be_false
    Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(
      short_signature, Beryl::Crypto::V1::SignatureFormat::FixedWidth, 48
    ).should be_nil

    trailing_signature = Bytes.new(97)
    signature.copy_to(trailing_signature)
    public_key.verify("p384 fixed width", trailing_signature, format: Beryl::Crypto::V1::SignatureFormat::FixedWidth).should be_false
    Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(
      trailing_signature, Beryl::Crypto::V1::SignatureFormat::FixedWidth, 48
    ).should be_nil

    leading_signature = Bytes.new(97)
    signature.copy_to(leading_signature[1, 96])
    public_key.verify("p384 fixed width", leading_signature, format: Beryl::Crypto::V1::SignatureFormat::FixedWidth).should be_false

    public_key.verify("p384 fixed width", Bytes.empty, format: Beryl::Crypto::V1::SignatureFormat::FixedWidth).should be_false
    Beryl::Crypto::V1::EllipticCurveSignatureEncoding.decode(
      Bytes.empty, Beryl::Crypto::V1::SignatureFormat::FixedWidth, 48
    ).should be_nil
  end
end
