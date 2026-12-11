require "../../../spec_helper"

describe "Beryl::Crypto::V1::XChaCha20Poly1305 limits (draft-irtf-cfrg-xchacha-03)" do
  it "accepts a 32-byte key and refuses 31, 33 and 0-byte keys with KeySizeMismatch" do
    key = Bytes.new(32) { |index| (index + 1).to_u8 }
    nonce = Bytes.new(24) { |index| (index + 0x20).to_u8 }
    cipher = Beryl::Crypto::V1::XChaCha20Poly1305.new(key)

    {Bytes.new(12) { |index| index.to_u8 }, Bytes.new(4096) { |index| (index & 0xff).to_u8 }}.each do |plaintext|
      sealed = cipher.encrypt(plaintext, nonce: nonce, associated_data: "header")
      cipher.decrypt(sealed, nonce: nonce, associated_data: "header").should eq(plaintext)
    end

    {0, 31, 33}.each do |bad_size|
      expect_raises(Beryl::Crypto::KeySizeMismatch, "an XChaCha20-Poly1305 key is 32 bytes, not #{bad_size}") do
        Beryl::Crypto::V1::XChaCha20Poly1305.new(Bytes.new(bad_size, 0x11_u8))
      end
    end
  end

  it "accepts a 24-byte nonce and refuses 23, 25 and 0-byte nonces with NonceSizeMismatch across every entry point" do
    key = Bytes.new(32) { |index| (index + 0x40).to_u8 }
    nonce = Bytes.new(24) { |index| (index + 0x60).to_u8 }
    cipher = Beryl::Crypto::V1::XChaCha20Poly1305.new(key)
    plaintext = "xchacha20-poly1305".to_slice

    sealed = cipher.encrypt(plaintext, nonce: nonce, associated_data: "aad")
    sealed_into = Bytes.new(plaintext.size + cipher.tag_bytesize)
    cipher.encrypt(plaintext, into: sealed_into, nonce: nonce, associated_data: "aad")
    sealed_into.should eq(sealed)

    cipher.decrypt(sealed, nonce: nonce, associated_data: "aad").should eq(plaintext)
    opened_into = Bytes.new(plaintext.size)
    cipher.decrypt(sealed, into: opened_into, nonce: nonce, associated_data: "aad").should be_true
    opened_into.should eq(plaintext)
    cipher.authentic?(sealed, nonce: nonce, associated_data: "aad").should be_true

    {0, 23, 25}.each do |bad_size|
      bad_nonce = Bytes.new(bad_size, 0x22_u8)
      expected_message = "an XChaCha20-Poly1305 nonce is 24 bytes, not #{bad_size}"

      expect_raises(Beryl::Crypto::NonceSizeMismatch, expected_message) do
        cipher.encrypt(plaintext, nonce: bad_nonce)
      end
      expect_raises(Beryl::Crypto::NonceSizeMismatch, expected_message) do
        cipher.encrypt(plaintext, into: Bytes.new(plaintext.size + cipher.tag_bytesize), nonce: bad_nonce)
      end
      expect_raises(Beryl::Crypto::NonceSizeMismatch, expected_message) do
        cipher.decrypt(sealed, nonce: bad_nonce)
      end
      expect_raises(Beryl::Crypto::NonceSizeMismatch, expected_message) do
        cipher.decrypt(sealed, into: Bytes.new(plaintext.size), nonce: bad_nonce)
      end
      expect_raises(Beryl::Crypto::NonceSizeMismatch, expected_message) do
        cipher.authentic?(sealed, nonce: bad_nonce)
      end
    end
  end
end
