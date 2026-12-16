require "../../spec_helper"

private alias TLS = Beryl::TLS

# The uncompressed point of a fresh key on each curve, at its full length.
private def secp256r1_share : Bytes
  Beryl::Crypto::V1::P256::PrivateKey.generate.public_key.to_uncompressed
end

private def secp384r1_share : Bytes
  Beryl::Crypto::V1::P384::PrivateKey.generate.public_key.to_uncompressed
end

# Decodes *share* as the secp256r1 exchange does.
private def decode_secp256r1(share : Bytes) : Beryl::Crypto::V1::P256::PublicKey
  TLS::KeyExchange.decode_uncompressed_point(share, "secp256r1", 65_u8) do |encoded|
    Beryl::Crypto::V1::P256::PublicKey.new(encoded)
  end
end

# Decodes *share* as the secp384r1 exchange does.
private def decode_secp384r1(share : Bytes) : Beryl::Crypto::V1::P384::PublicKey
  TLS::KeyExchange.decode_uncompressed_point(share, "secp384r1", TLS::Secp384r1Exchange::SHARE_BYTESIZE) do |encoded|
    Beryl::Crypto::V1::P384::PublicKey.new(encoded)
  end
end

private def refusal_of(& : -> _) : TLS::Error
  error = expect_raises(TLS::Error) { yield }
  error.alert_description.should eq(TLS::AlertDescription::IllegalParameter)
  error
end

describe TLS::KeyExchange do
  describe ".decode_uncompressed_point" do
    it "takes the share length as a UInt8: secp384r1's SHARE_BYTESIZE is 97_u8" do
      TLS::Secp384r1Exchange::SHARE_BYTESIZE.should be_a(UInt8)
      TLS::Secp384r1Exchange::SHARE_BYTESIZE.should eq(97_u8)
    end

    context "at the boundary: a share of exactly the point length" do
      it "decodes a 65-byte secp256r1 point" do
        share = secp256r1_share
        share.size.should eq(65)
        decode_secp256r1(share).to_uncompressed.should eq(share)
      end

      it "decodes a 97-byte secp384r1 point" do
        share = secp384r1_share
        share.size.should eq(97)
        decode_secp384r1(share).to_uncompressed.should eq(share)
      end
    end

    context "just past the boundary: a share one byte short or one byte long" do
      it "refuses 64 and 66 bytes on secp256r1 with illegal_parameter" do
        share = secp256r1_share
        [share[0, 64], Bytes.new(66).tap { |longer| share.copy_to(longer) }].each do |wrong|
          refusal_of { decode_secp256r1(wrong) }.message.should eq("a secp256r1 share that is not an uncompressed point of 65 bytes")
        end
      end

      it "refuses 96 and 98 bytes on secp384r1 with illegal_parameter" do
        share = secp384r1_share
        [share[0, 96], Bytes.new(98).tap { |longer| share.copy_to(longer) }].each do |wrong|
          refusal_of { decode_secp384r1(wrong) }.message.should eq("a secp384r1 share that is not an uncompressed point of 97 bytes")
        end
      end
    end

    context "missing input: an empty share" do
      it "refuses an empty share on each curve with illegal_parameter" do
        refusal_of { decode_secp256r1(Bytes.empty) }.message.should eq("a secp256r1 share that is not an uncompressed point of 65 bytes")
        refusal_of { decode_secp384r1(Bytes.empty) }.message.should eq("a secp384r1 share that is not an uncompressed point of 97 bytes")
      end
    end
  end
end
