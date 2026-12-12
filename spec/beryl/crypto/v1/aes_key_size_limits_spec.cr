require "../../../spec_helper"

describe Beryl::Crypto::V1::BitslicedAdvancedEncryptionStandard do
  describe ".round_count_for and AES cipher key sizes" do
    it "accepts 16, 24, and 32-byte keys across AESGCM, AESCBC, AESCTR, and round_count_for" do
      gcm_nonce = Bytes.new(12) { |index| (index + 1).to_u8 }
      iv = Bytes.new(16) { |index| (index + 0x10).to_u8 }
      plaintext = "fips 197 aes key sizes".to_slice

      { {16, 10}, {24, 12}, {32, 14} }.each do |key_bytesize, expected_rounds|
        Beryl::Crypto::V1::BitslicedAdvancedEncryptionStandard.round_count_for(key_bytesize).should eq(expected_rounds)

        key = Bytes.new(key_bytesize) { |index| (index + 0x20).to_u8 }

        gcm = Beryl::Crypto::V1::AESGCM.new(key)
        gcm_sealed = gcm.encrypt(plaintext, nonce: gcm_nonce)
        gcm.decrypt(gcm_sealed, nonce: gcm_nonce).should eq(plaintext)

        cbc = Beryl::Crypto::Compatibility::AESCBC.new(key)
        cbc_sealed = cbc.encrypt(plaintext, initialization_vector: iv)
        cbc.decrypt(cbc_sealed, initialization_vector: iv).should eq(plaintext)

        ctr = Beryl::Crypto::Compatibility::AESCTR.new(key)
        ctr_sealed = ctr.encrypt(plaintext, initial_counter_block: iv)
        ctr.decrypt(ctr_sealed, initial_counter_block: iv).should eq(plaintext)
      end
    end

    context "at the boundary: smallest (16 bytes) and largest (32 bytes) valid AES key sizes" do
      it "accepts 16-byte and 32-byte keys with empty plaintexts across AESGCM, AESCBC, and AESCTR" do
        gcm_nonce = Bytes.new(12) { |index| (index + 1).to_u8 }
        iv = Bytes.new(16) { |index| (index + 0x10).to_u8 }

        {16, 32}.each do |key_bytesize|
          key = Bytes.new(key_bytesize) { |index| (index + 0x20).to_u8 }

          gcm = Beryl::Crypto::V1::AESGCM.new(key)
          gcm_sealed = gcm.encrypt(Bytes.empty, nonce: gcm_nonce)
          gcm.decrypt(gcm_sealed, nonce: gcm_nonce).should eq(Bytes.empty)

          cbc = Beryl::Crypto::Compatibility::AESCBC.new(key)
          cbc_sealed = cbc.encrypt(Bytes.empty, initialization_vector: iv)
          cbc.decrypt(cbc_sealed, initialization_vector: iv).should eq(Bytes.empty)

          ctr = Beryl::Crypto::Compatibility::AESCTR.new(key)
          ctr_sealed = ctr.encrypt(Bytes.empty, initial_counter_block: iv)
          ctr.decrypt(ctr_sealed, initial_counter_block: iv).should eq(Bytes.empty)
        end
      end
    end

    context "just past the boundary: 0, 15, 17, 23, 25, 31, and 33-byte keys" do
      it "refuses 0, 15, 17, 23, 25, 31, and 33-byte keys with KeySizeMismatch and exact message across AESGCM, AESCBC, AESCTR, and round_count_for" do
        {0, 15, 17, 23, 25, 31, 33}.each do |bad_size|
          bad_key = Bytes.new(bad_size, 0x33_u8)
          expected_message = "an AES key is 16, 24 or 32 bytes, not #{bad_size}"

          error = expect_raises(Beryl::Crypto::KeySizeMismatch) do
            Beryl::Crypto::V1::AESGCM.new(bad_key)
          end
          error.message.should eq(expected_message)

          error = expect_raises(Beryl::Crypto::KeySizeMismatch) do
            Beryl::Crypto::Compatibility::AESCBC.new(bad_key)
          end
          error.message.should eq(expected_message)

          error = expect_raises(Beryl::Crypto::KeySizeMismatch) do
            Beryl::Crypto::Compatibility::AESCTR.new(bad_key)
          end
          error.message.should eq(expected_message)

          error = expect_raises(Beryl::Crypto::KeySizeMismatch) do
            Beryl::Crypto::V1::BitslicedAdvancedEncryptionStandard.round_count_for(bad_size)
          end
          error.message.should eq(expected_message)
        end
      end
    end
  end
end
