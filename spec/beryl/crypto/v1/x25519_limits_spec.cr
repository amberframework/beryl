require "../../../spec_helper"

describe "Beryl::Crypto::V1::X25519 limits (RFC 7748)" do
  it "accepts 32-byte public keys (including 0x00 and 0xff fills) and refuses 31, 33 and 0 bytes with KeySizeMismatch" do
    all_zero = Bytes.new(32, 0x00_u8)
    all_ones = Bytes.new(32, 0xff_u8)
    Beryl::Crypto::V1::X25519::PublicKey.new(all_zero).to_slice.should eq(all_zero)
    Beryl::Crypto::V1::X25519::PublicKey.new(all_ones).to_slice.should eq(all_ones)

    alice = Beryl::Crypto::V1::X25519::PrivateKey.generate
    bob = Beryl::Crypto::V1::X25519::PrivateKey.generate
    decoded_bob_public = Beryl::Crypto::V1::X25519::PublicKey.new(bob.public_key.to_slice)
    alice.shared_secret(decoded_bob_public).should eq(bob.shared_secret(alice.public_key))

    {0, 31, 33}.each do |bad_size|
      expect_raises(Beryl::Crypto::KeySizeMismatch, "an X25519 public key is 32 bytes, not #{bad_size}") do
        Beryl::Crypto::V1::X25519::PublicKey.new(Bytes.new(bad_size, 0x09_u8))
      end
    end
  end

  it "accepts 32-byte private keys and refuses 31, 33 and 0 bytes with KeySizeMismatch" do
    all_zero = Bytes.new(32, 0x00_u8)
    all_ones = Bytes.new(32, 0xff_u8)
    Beryl::Crypto::V1::X25519::PrivateKey.new(all_zero).to_slice.should eq(all_zero)
    Beryl::Crypto::V1::X25519::PrivateKey.new(all_ones).to_slice.should eq(all_ones)

    alice = Beryl::Crypto::V1::X25519::PrivateKey.new(all_zero)
    bob = Beryl::Crypto::V1::X25519::PrivateKey.new(all_ones)
    shared = alice.shared_secret(bob.public_key)
    shared.should_not be_nil
    shared.should eq(bob.shared_secret(alice.public_key))

    {0, 31, 33}.each do |bad_size|
      expect_raises(Beryl::Crypto::KeySizeMismatch, "an X25519 private key is 32 bytes, not #{bad_size}") do
        Beryl::Crypto::V1::X25519::PrivateKey.new(Bytes.new(bad_size, 0x01_u8))
      end
    end
  end
end
