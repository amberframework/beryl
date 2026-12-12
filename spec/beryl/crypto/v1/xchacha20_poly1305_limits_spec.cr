require "../../../spec_helper"

describe Beryl::Crypto::V1::XChaCha20Poly1305 do
  describe ".new" do
    it "accepts a 32-byte key and round-trips short and multi-block plaintexts" do
      key = Bytes.new(32) { |index| (index + 1).to_u8 }
      nonce = Bytes.new(24) { |index| (index + 0x20).to_u8 }
      cipher = Beryl::Crypto::V1::XChaCha20Poly1305.new(key)

      {Bytes.new(12) { |index| index.to_u8 }, Bytes.new(4096) { |index| (index & 0xff).to_u8 }}.each do |plaintext|
        sealed = cipher.encrypt(plaintext, nonce: nonce, associated_data: "header")
        cipher.decrypt(sealed, nonce: nonce, associated_data: "header").should eq(plaintext)
      end
    end

    context "at the boundary: exact 32-byte key" do
      it "accepts a 32-byte key with an empty plaintext" do
        key = Bytes.new(32) { |index| (index + 1).to_u8 }
        nonce = Bytes.new(24) { |index| (index + 0x20).to_u8 }
        cipher = Beryl::Crypto::V1::XChaCha20Poly1305.new(key)

        sealed = cipher.encrypt(Bytes.empty, nonce: nonce, associated_data: "header")
        cipher.decrypt(sealed, nonce: nonce, associated_data: "header").should eq(Bytes.empty)
      end
    end

    context "just past the boundary: 0, 31, and 33-byte keys" do
      it "refuses 0, 31, and 33-byte keys with KeySizeMismatch and the exact error message" do
        {0, 31, 33}.each do |bad_size|
          error = expect_raises(Beryl::Crypto::KeySizeMismatch) do
            Beryl::Crypto::V1::XChaCha20Poly1305.new(Bytes.new(bad_size, 0x11_u8))
          end
          error.message.should eq("an XChaCha20-Poly1305 key is 32 bytes, not #{bad_size}")
        end
      end
    end
  end

  describe "#encrypt, #decrypt, and #authentic?" do
    it "accepts a 24-byte nonce across every entry point" do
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
    end

    context "at the boundary: exact 24-byte nonce with empty plaintext" do
      it "accepts a 24-byte nonce with an empty plaintext across every entry point" do
        key = Bytes.new(32) { |index| (index + 0x40).to_u8 }
        nonce = Bytes.new(24) { |index| (index + 0x60).to_u8 }
        cipher = Beryl::Crypto::V1::XChaCha20Poly1305.new(key)

        sealed = cipher.encrypt(Bytes.empty, nonce: nonce, associated_data: "aad")
        sealed_into = Bytes.new(cipher.tag_bytesize)
        cipher.encrypt(Bytes.empty, into: sealed_into, nonce: nonce, associated_data: "aad")
        sealed_into.should eq(sealed)

        cipher.decrypt(sealed, nonce: nonce, associated_data: "aad").should eq(Bytes.empty)
        opened_into = Bytes.empty
        cipher.decrypt(sealed, into: opened_into, nonce: nonce, associated_data: "aad").should be_true
        cipher.authentic?(sealed, nonce: nonce, associated_data: "aad").should be_true
      end
    end

    context "just past the boundary: 0, 23, and 25-byte nonces" do
      it "refuses 0, 23, and 25-byte nonces with NonceSizeMismatch and the exact error message across every entry point" do
        key = Bytes.new(32) { |index| (index + 0x40).to_u8 }
        nonce = Bytes.new(24) { |index| (index + 0x60).to_u8 }
        cipher = Beryl::Crypto::V1::XChaCha20Poly1305.new(key)
        plaintext = "xchacha20-poly1305".to_slice
        sealed = cipher.encrypt(plaintext, nonce: nonce, associated_data: "aad")

        {0, 23, 25}.each do |bad_size|
          bad_nonce = Bytes.new(bad_size, 0x22_u8)
          expected_message = "an XChaCha20-Poly1305 nonce is 24 bytes, not #{bad_size}"

          error = expect_raises(Beryl::Crypto::NonceSizeMismatch) do
            cipher.encrypt(plaintext, nonce: bad_nonce, associated_data: "aad")
          end
          error.message.should eq(expected_message)

          error = expect_raises(Beryl::Crypto::NonceSizeMismatch) do
            cipher.encrypt(plaintext, into: Bytes.new(plaintext.size + cipher.tag_bytesize), nonce: bad_nonce, associated_data: "aad")
          end
          error.message.should eq(expected_message)

          error = expect_raises(Beryl::Crypto::NonceSizeMismatch) do
            cipher.decrypt(sealed, nonce: bad_nonce, associated_data: "aad")
          end
          error.message.should eq(expected_message)

          error = expect_raises(Beryl::Crypto::NonceSizeMismatch) do
            cipher.decrypt(sealed, into: Bytes.new(plaintext.size), nonce: bad_nonce, associated_data: "aad")
          end
          error.message.should eq(expected_message)

          error = expect_raises(Beryl::Crypto::NonceSizeMismatch) do
            cipher.authentic?(sealed, nonce: bad_nonce, associated_data: "aad")
          end
          error.message.should eq(expected_message)
        end
      end
    end
  end
end
