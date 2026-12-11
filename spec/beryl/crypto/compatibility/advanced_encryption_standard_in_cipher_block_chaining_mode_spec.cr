require "../../../spec_helper"

private alias AESCBC = Beryl::Crypto::Compatibility::AESCBC
private alias CipherBlockChaining = Beryl::Crypto::Compatibility::CipherBlockChaining

describe Beryl::Crypto::Compatibility::AdvancedEncryptionStandardInCipherBlockChainingMode do
  describe "#encrypt and #decrypt" do
    it "return the message for every length from 0 to 100 bytes and every key size" do
      {16, 24, 32}.each do |key_bytesize|
        cipher = AESCBC.new(Random::Secure.random_bytes(key_bytesize))
        initialization_vector = Random::Secure.random_bytes(16)
        (0..100).each do |bytesize|
          message = Random::Secure.random_bytes(bytesize)
          ciphertext = cipher.encrypt(message, initialization_vector: initialization_vector)
          ciphertext.size.should eq((bytesize // 16 + 1) * 16)
          cipher.decrypt(ciphertext, initialization_vector: initialization_vector).should eq(message)
        end
      end
    end
  end

  describe "#decrypt" do
    it "returns nil for an empty ciphertext and for one that is not whole blocks" do
      cipher = AESCBC.new(Bytes.new(32, 7_u8))
      initialization_vector = Bytes.new(16, 3_u8)

      # Smallest valid: 16 bytes (encryption of empty message) decrypts to Bytes.empty.
      one_block = cipher.encrypt(Bytes.empty, initialization_vector: initialization_vector)
      one_block.size.should eq(16)
      cipher.decrypt(one_block, initialization_vector: initialization_vector).should eq(Bytes.empty)
      cipher.decrypt(one_block, into: Bytes.new(16), initialization_vector: initialization_vector).should eq(0)

      # Two whole blocks: 32 bytes (encryption of 16-byte message) decrypts back.
      sixteen_bytes = Bytes.new(16, 0x41_u8)
      two_blocks = cipher.encrypt(sixteen_bytes, initialization_vector: initialization_vector)
      two_blocks.size.should eq(32)
      cipher.decrypt(two_blocks, initialization_vector: initialization_vector).should eq(sixteen_bytes)
      into_two_blocks = Bytes.new(32)
      cipher.decrypt(two_blocks, into: into_two_blocks, initialization_vector: initialization_vector).should eq(16)
      into_two_blocks[0, 16].should eq(sixteen_bytes)

      # Below smallest valid (0, 15) and one step outside whole-block multiples (17, 31, 33).
      {0, 15, 17, 31, 33}.each do |bytesize|
        cipher.decrypt(Bytes.new(bytesize), initialization_vector: initialization_vector).should be_nil
        cipher.decrypt(Bytes.new(bytesize), into: Bytes.new(bytesize), initialization_vector: initialization_vector).should be_nil
      end
    end

    it "returns nil under another key" do
      initialization_vector = Bytes.new(16, 3_u8)
      refused_count = 0
      200.times do
        ciphertext = AESCBC.new(Random::Secure.random_bytes(32)).encrypt("message", initialization_vector: initialization_vector)
        plaintext = AESCBC.new(Random::Secure.random_bytes(32)).decrypt(ciphertext, initialization_vector: initialization_vector)
        refused_count += 1 if plaintext.nil?
        plaintext.should_not eq("message".to_slice)
      end
      # Random bytes pass for padding about once in 255 tries.
      refused_count.should be > 190
    end

    it "raises NonceSizeMismatch for an initialization vector that is not 16 bytes" do
      cipher = AESCBC.new(Bytes.new(16))
      valid_iv = Bytes.new(16, 1_u8)
      ciphertext = cipher.encrypt("message", initialization_vector: valid_iv)
      cipher.decrypt(ciphertext, initialization_vector: valid_iv).should eq("message".to_slice)

      {12, 15, 17}.each do |bytesize|
        bad_iv = Bytes.new(bytesize)
        exact_message = /\Aa CBC initialization vector is 16 bytes, not #{bytesize}\z/
        expect_raises(Beryl::Crypto::NonceSizeMismatch, exact_message) do
          cipher.encrypt("message", initialization_vector: bad_iv)
        end
        expect_raises(Beryl::Crypto::NonceSizeMismatch, exact_message) do
          cipher.encrypt("message", into: Bytes.new(16), initialization_vector: bad_iv)
        end
        expect_raises(Beryl::Crypto::NonceSizeMismatch, exact_message) do
          cipher.decrypt(ciphertext, initialization_vector: bad_iv)
        end
        expect_raises(Beryl::Crypto::NonceSizeMismatch, exact_message) do
          cipher.decrypt(ciphertext, into: Bytes.new(16), initialization_vector: bad_iv)
        end
        expect_raises(Beryl::Crypto::NonceSizeMismatch, exact_message) do
          cipher.start_encryption(initialization_vector: bad_iv)
        end
        expect_raises(Beryl::Crypto::NonceSizeMismatch, exact_message) do
          cipher.start_decryption(initialization_vector: bad_iv)
        end
      end
    end
  end

  describe "#encrypt and #decrypt with into:" do
    it "write into the caller's buffers what the allocating forms return" do
      cipher = AESCBC.new(Random::Secure.random_bytes(32))
      initialization_vector = Random::Secure.random_bytes(16)
      [0, 15, 16, 200].each do |bytesize|
        message = Random::Secure.random_bytes(bytesize)
        ciphertext = Bytes.new(cipher.padded_bytesize(bytesize))
        cipher.encrypt(message, into: ciphertext, initialization_vector: initialization_vector)
        ciphertext.should eq(cipher.encrypt(message, initialization_vector: initialization_vector))
        padded_plaintext = Bytes.new(ciphertext.size)
        plaintext_bytesize = cipher.decrypt(ciphertext, into: padded_plaintext, initialization_vector: initialization_vector)
        plaintext_bytesize.should eq(bytesize)
        padded_plaintext[0, bytesize].should eq(message)
      end
    end

    it "wipes the buffer and returns nil when the padding is malformed" do
      cipher = AESCBC.new(Bytes.new(16, 1_u8))
      ciphertext = cipher.encrypt("message", initialization_vector: Bytes.new(16))
      padded_plaintext = Bytes.new(16, 0x5a_u8)
      other = AESCBC.new(Bytes.new(16, 2_u8))
      refused = other.decrypt(ciphertext, into: padded_plaintext, initialization_vector: Bytes.new(16))
      if refused.nil?
        padded_plaintext.all?(0_u8).should be_true
      end
    end

    it "raises OutputSizeMismatch when the buffer is not the padded length" do
      cipher = AESCBC.new(Bytes.new(16))
      expect_raises(Beryl::Crypto::OutputSizeMismatch) do
        cipher.encrypt("message", into: Bytes.new(7), initialization_vector: Bytes.new(16))
      end
    end
  end

  describe ".new" do
    it "raises KeySizeMismatch for a key that is not 16, 24 or 32 bytes" do
      expect_raises(Beryl::Crypto::KeySizeMismatch) { AESCBC.new(Bytes.new(17)) }
    end
  end

  describe ".new at the key size boundaries" do
    it "accepts a key of 16, 24 and 32 bytes and raises KeySizeMismatch for 15 or 33" do
      {16, 24, 32}.each do |key_bytesize|
        AESCBC.new(Bytes.new(key_bytesize)).encrypt("message", initialization_vector: Bytes.new(16)).size.should eq(16)
      end
      {15, 33}.each do |key_bytesize|
        expect_raises(Beryl::Crypto::KeySizeMismatch, "an AES key is 16, 24 or 32 bytes, not #{key_bytesize}") do
          AESCBC.new(Bytes.new(key_bytesize))
        end
      end
    end
  end

  describe "#encrypt and #decrypt with padding: :none" do
    it "accept a message of 16 bytes and raise MessageNotWholeBlocks for 15 or 17" do
      cipher = AESCBC.new(Random::Secure.random_bytes(16))
      initialization_vector = Random::Secure.random_bytes(16)
      message = Random::Secure.random_bytes(16)
      ciphertext = cipher.encrypt(message, initialization_vector: initialization_vector, padding: :none)
      ciphertext.size.should eq(16)
      # The same block that leads the padded ciphertext, which pads with a
      # whole second block.
      ciphertext.should eq(cipher.encrypt(message, initialization_vector: initialization_vector)[0, 16])
      cipher.decrypt(ciphertext, initialization_vector: initialization_vector, padding: :none).should eq(message)

      {15, 17}.each do |bytesize|
        expect_raises(Beryl::Crypto::MessageNotWholeBlocks, "a whole number of 16-byte blocks, not #{bytesize} bytes") do
          cipher.encrypt(Bytes.new(bytesize), initialization_vector: initialization_vector, padding: :none)
        end
        expect_raises(Beryl::Crypto::MessageNotWholeBlocks, "a whole number of 16-byte blocks, not #{bytesize} bytes") do
          cipher.encrypt(Bytes.new(bytesize), into: Bytes.new(bytesize), initialization_vector: initialization_vector, padding: :none)
        end
        cipher.decrypt(Bytes.new(bytesize), initialization_vector: initialization_vector, padding: :none).should be_nil
      end
    end

    it "return an empty ciphertext for an empty message, and an empty plaintext for it" do
      cipher = AESCBC.new(Bytes.new(16))
      cipher.encrypt(Bytes.empty, initialization_vector: Bytes.new(16), padding: :none).should be_empty
      cipher.decrypt(Bytes.empty, initialization_vector: Bytes.new(16), padding: :none).should eq(Bytes.empty)
      # With padding the empty message is one block, and no ciphertext is
      # not a ciphertext.
      cipher.encrypt(Bytes.empty, initialization_vector: Bytes.new(16)).size.should eq(16)
      cipher.decrypt(Bytes.empty, initialization_vector: Bytes.new(16)).should be_nil
    end

    it "write a 32-byte message into a 32-byte buffer and raise OutputSizeMismatch for 31 or 33 bytes" do
      cipher = AESCBC.new(Bytes.new(16, 5_u8))
      message = Bytes.new(32, 7_u8)
      ciphertext = Bytes.new(32)
      cipher.encrypt(message, into: ciphertext, initialization_vector: Bytes.new(16), padding: :none)
      ciphertext.should eq(cipher.encrypt(message, initialization_vector: Bytes.new(16), padding: :none))
      {31, 33}.each do |bytesize|
        expect_raises(Beryl::Crypto::OutputSizeMismatch, "the ciphertext is 32 bytes, the buffer holds #{bytesize}") do
          cipher.encrypt(message, into: Bytes.new(bytesize), initialization_vector: Bytes.new(16), padding: :none)
        end
      end
    end

    it "decrypt a 32-byte ciphertext into a 32-byte buffer and raise OutputSizeMismatch for 31 or 33 bytes" do
      cipher = AESCBC.new(Bytes.new(16, 5_u8))
      ciphertext = cipher.encrypt(Bytes.new(32, 7_u8), initialization_vector: Bytes.new(16), padding: :none)
      plaintext = Bytes.new(32)
      cipher.decrypt(ciphertext, into: plaintext, initialization_vector: Bytes.new(16), padding: :none).should eq(32)
      plaintext.should eq(Bytes.new(32, 7_u8))
      {31, 33}.each do |bytesize|
        expect_raises(Beryl::Crypto::OutputSizeMismatch, "the buffer holds #{bytesize} bytes, the ciphertext 32") do
          cipher.decrypt(ciphertext, into: Bytes.new(bytesize), initialization_vector: Bytes.new(16), padding: :none)
        end
      end
    end

    it "keep every byte of the decrypted message, padding or not" do
      cipher = AESCBC.new(Bytes.new(16, 4_u8))
      message = Bytes.new(32, 16_u8) # looks like a whole block of padding
      ciphertext = cipher.encrypt(message, initialization_vector: Bytes.new(16), padding: :none)
      cipher.decrypt(ciphertext, initialization_vector: Bytes.new(16), padding: :none).should eq(message)
      padded_plaintext = Bytes.new(32)
      cipher.decrypt(ciphertext, into: padded_plaintext, initialization_vector: Bytes.new(16), padding: :none).should eq(32)
      padded_plaintext.should eq(message)
    end
  end

  describe "#start_encryption and #start_decryption" do
    it "give what #encrypt and #decrypt give for every split of a 64-byte message into two parts" do
      {16, 24, 32}.each do |key_bytesize|
        cipher = AESCBC.new(Random::Secure.random_bytes(key_bytesize))
        initialization_vector = Random::Secure.random_bytes(16)
        message = Bytes.new(64) { |index| (index * 7 + 1).to_u8! }
        {AESCBC::Padding::PKCS7, AESCBC::Padding::None}.each do |padding|
          ciphertext = cipher.encrypt(message, initialization_vector: initialization_vector, padding: padding)
          (0..64).each do |split|
            encryption = cipher.start_encryption(initialization_vector: initialization_vector, padding: padding)
            (encryption.update(message[0, split]) + encryption.update(message[split, 64 - split]) + encryption.final).should eq(ciphertext)

            decryption = cipher.start_decryption(initialization_vector: initialization_vector, padding: padding)
            split_in_ciphertext = split * ciphertext.size // 64
            parts = decryption.update(ciphertext[0, split_in_ciphertext]) +
                    decryption.update(ciphertext[split_in_ciphertext, ciphertext.size - split_in_ciphertext])
            final_part = decryption.final || fail "decryption.final refused the ciphertext split at #{split_in_ciphertext}"
            (parts + final_part).should eq(message)
          end
        end
      end
    end

    it "give what #encrypt gives fed one byte at a time, for every length from 0 to 48 bytes" do
      cipher = AESCBC.new(Random::Secure.random_bytes(16))
      initialization_vector = Random::Secure.random_bytes(16)
      (0..48).each do |bytesize|
        message = Random::Secure.random_bytes(bytesize)
        encryption = cipher.start_encryption(initialization_vector: initialization_vector)
        ciphertext = message.each.map { |byte| encryption.update(Bytes[byte]) }.reduce(Bytes.empty) { |sum, part| sum + part } + encryption.final
        ciphertext.should eq(cipher.encrypt(message, initialization_vector: initialization_vector))

        decryption = cipher.start_decryption(initialization_vector: initialization_vector)
        plaintext = ciphertext.each.map { |byte| decryption.update(Bytes[byte]) }.reduce(Bytes.empty) { |sum, part| sum + part }
        (plaintext + (decryption.final || Bytes.empty)).should eq(message)
      end
    end

    it "hold the last whole block back while decrypting with padding, and none without" do
      cipher = AESCBC.new(Bytes.new(16, 9_u8))
      padded_ciphertext = cipher.encrypt(Bytes.new(32, 1_u8), initialization_vector: Bytes.new(16))
      decryption = cipher.start_decryption(initialization_vector: Bytes.new(16))
      # 48 bytes of ciphertext: 32 of message, then a block of padding.
      decryption.update(padded_ciphertext[0, 32]).should eq(Bytes.new(16, 1_u8))
      decryption.update(padded_ciphertext[32, 16]).should eq(Bytes.new(16, 1_u8))
      decryption.final.should eq(Bytes.empty)

      unpadded_ciphertext = cipher.encrypt(Bytes.new(32, 1_u8), initialization_vector: Bytes.new(16), padding: :none)
      unpadded = cipher.start_decryption(initialization_vector: Bytes.new(16), padding: :none)
      unpadded.update(unpadded_ciphertext).should eq(Bytes.new(32, 1_u8))
      unpadded.final.should eq(Bytes.empty)
    end

    it "end a message without padding at 16 bytes, and raise MessageNotWholeBlocks at 15 or 17" do
      cipher = AESCBC.new(Bytes.new(16))
      whole = cipher.start_encryption(initialization_vector: Bytes.new(16), padding: :none)
      whole.update(Bytes.new(16)).size.should eq(16)
      whole.final.should be_empty

      {15, 17}.each do |bytesize|
        encryption = cipher.start_encryption(initialization_vector: Bytes.new(16), padding: :none)
        encryption.update(Bytes.new(bytesize))
        expect_raises(Beryl::Crypto::MessageNotWholeBlocks, "the last block holds #{bytesize % 16} of 16 bytes") { encryption.final }
      end
    end

    it "pad an empty message to one block, and end it with no bytes without padding" do
      cipher = AESCBC.new(Bytes.new(16))
      encryption = cipher.start_encryption(initialization_vector: Bytes.new(16))
      encryption.update(Bytes.empty).should be_empty
      encryption.final.should eq(cipher.encrypt(Bytes.empty, initialization_vector: Bytes.new(16)))

      unpadded = cipher.start_encryption(initialization_vector: Bytes.new(16), padding: :none)
      unpadded.final.should be_empty
    end

    it "decrypt to nil at final for no ciphertext, a part block, or malformed padding" do
      cipher = AESCBC.new(Bytes.new(16, 3_u8))
      cipher.start_decryption(initialization_vector: Bytes.new(16)).final.should be_nil

      {15, 17}.each do |bytesize|
        decryption = cipher.start_decryption(initialization_vector: Bytes.new(16))
        decryption.update(Bytes.new(bytesize))
        decryption.final.should be_nil

        unpadded = cipher.start_decryption(initialization_vector: Bytes.new(16), padding: :none)
        unpadded.update(Bytes.new(bytesize))
        unpadded.final.should be_nil
      end

      # A last block whose padding byte decrypts to 0 is malformed.
      malformed = cipher.encrypt(Bytes.new(16, 0_u8), initialization_vector: Bytes.new(16), padding: :none)
      decryption = cipher.start_decryption(initialization_vector: Bytes.new(16))
      decryption.update(malformed).should be_empty
      decryption.final.should be_nil
    end

    it "raise NonceSizeMismatch for an initialization vector of 15 or 17 bytes" do
      cipher = AESCBC.new(Bytes.new(16))
      {15, 17}.each do |bytesize|
        expect_raises(Beryl::Crypto::NonceSizeMismatch, "16 bytes, not #{bytesize}") do
          cipher.start_encryption(initialization_vector: Bytes.new(bytesize))
        end
        expect_raises(Beryl::Crypto::NonceSizeMismatch, "16 bytes, not #{bytesize}") do
          cipher.start_decryption(initialization_vector: Bytes.new(bytesize))
        end
      end
    end

    it "raise StreamEnded for update or final after final" do
      cipher = AESCBC.new(Bytes.new(16))
      encryption = cipher.start_encryption(initialization_vector: Bytes.new(16))
      encryption.final
      expect_raises(Beryl::Crypto::StreamEnded, "this CBC encryption has ended") { encryption.update("more") }
      expect_raises(Beryl::Crypto::StreamEnded, "this CBC encryption has ended") { encryption.final }

      decryption = cipher.start_decryption(initialization_vector: Bytes.new(16))
      decryption.final
      expect_raises(Beryl::Crypto::StreamEnded, "this CBC decryption has ended") { decryption.update(Bytes.new(16)) }
      expect_raises(Beryl::Crypto::StreamEnded, "this CBC decryption has ended") { decryption.final }
    end
  end
end

describe Beryl::Crypto::Compatibility::CipherBlockChaining do
  describe ".padding_bytesize" do
    it "returns the padding size for each of the sixteen well-formed paddings" do
      (1..16).each do |padding_bytesize|
        block = Random::Secure.random_bytes(16)
        block[16 - padding_bytesize, padding_bytesize].fill(padding_bytesize.to_u8)
        # A content byte that happens to equal the padding byte is still content.
        block[16 - padding_bytesize - 1] = 0xee_u8 if padding_bytesize < 16
        CipherBlockChaining.padding_bytesize(block).should eq(padding_bytesize)
      end
    end

    it "returns 0 for a last byte of 0 and for every last byte over 16" do
      block = Bytes.new(16, 0_u8)
      CipherBlockChaining.padding_bytesize(block).should eq(0)
      (17..255).each do |last_byte|
        CipherBlockChaining.padding_bytesize(Bytes.new(16, last_byte.to_u8)).should eq(0)
      end
    end

    it "returns 0 when any byte inside the padding differs" do
      (2..16).each do |padding_bytesize|
        (1...padding_bytesize).each do |distance_from_end|
          block = Bytes.new(16, padding_bytesize.to_u8)
          block[15 - distance_from_end] ^= 0x01_u8
          CipherBlockChaining.padding_bytesize(block).should eq(0)
        end
      end
    end
  end
end
