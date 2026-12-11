require "../../../spec_helper"

describe Beryl::Crypto::V1::X25519::PublicKey do
  describe ".new" do
    it "accepts a valid 32-byte peer public key for key agreement" do
      alice = Beryl::Crypto::V1::X25519::PrivateKey.generate
      bob = Beryl::Crypto::V1::X25519::PrivateKey.generate
      decoded_bob_public = Beryl::Crypto::V1::X25519::PublicKey.new(bob.public_key.to_slice)
      alice.shared_secret(decoded_bob_public).should eq(bob.shared_secret(alice.public_key))
    end

    context "at the boundary: exact 32-byte all-zero and all-0xff public keys" do
      it "accepts 32-byte all-zero and all-0xff public keys" do
        all_zero = Bytes.new(32, 0x00_u8)
        all_ones = Bytes.new(32, 0xff_u8)
        Beryl::Crypto::V1::X25519::PublicKey.new(all_zero).to_slice.should eq(all_zero)
        Beryl::Crypto::V1::X25519::PublicKey.new(all_ones).to_slice.should eq(all_ones)
      end
    end

    context "just past the boundary: 0, 31, and 33-byte public keys" do
      it "refuses 0, 31, and 33-byte public keys with KeySizeMismatch and the exact error message" do
        {0, 31, 33}.each do |bad_size|
          error = expect_raises(Beryl::Crypto::KeySizeMismatch) do
            Beryl::Crypto::V1::X25519::PublicKey.new(Bytes.new(bad_size, 0x09_u8))
          end
          error.message.should eq("an X25519 public key is 32 bytes, not #{bad_size}")
        end
      end
    end
  end
end

describe Beryl::Crypto::V1::X25519::PrivateKey do
  describe ".new" do
    it "accepts a valid 32-byte private key for key agreement" do
      alice = Beryl::Crypto::V1::X25519::PrivateKey.new(Bytes.new(32) { |index| (index + 1).to_u8 })
      bob = Beryl::Crypto::V1::X25519::PrivateKey.new(Bytes.new(32) { |index| (index + 0x41).to_u8 })
      shared = alice.shared_secret(bob.public_key)
      shared.should_not be_nil
      shared.should eq(bob.shared_secret(alice.public_key))
    end

    context "at the boundary: exact 32-byte all-zero and all-0xff private keys" do
      it "accepts 32-byte all-zero and all-0xff private keys and derives a matching shared secret" do
        all_zero = Bytes.new(32, 0x00_u8)
        all_ones = Bytes.new(32, 0xff_u8)
        alice = Beryl::Crypto::V1::X25519::PrivateKey.new(all_zero)
        bob = Beryl::Crypto::V1::X25519::PrivateKey.new(all_ones)
        alice.to_slice.should eq(all_zero)
        bob.to_slice.should eq(all_ones)

        shared = alice.shared_secret(bob.public_key)
        shared.should_not be_nil
        shared.should eq(bob.shared_secret(alice.public_key))
      end
    end

    context "just past the boundary: 0, 31, and 33-byte private keys" do
      it "refuses 0, 31, and 33-byte private keys with KeySizeMismatch and the exact error message" do
        {0, 31, 33}.each do |bad_size|
          error = expect_raises(Beryl::Crypto::KeySizeMismatch) do
            Beryl::Crypto::V1::X25519::PrivateKey.new(Bytes.new(bad_size, 0x01_u8))
          end
          error.message.should eq("an X25519 private key is 32 bytes, not #{bad_size}")
        end
      end
    end
  end
end
