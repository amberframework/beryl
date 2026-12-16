require "../../../spec_helper"

private alias AESCBC = Beryl::Crypto::Compatibility::AESCBC
private alias CipherBlockChaining = Beryl::Crypto::Compatibility::CipherBlockChaining

private class InspectableDecryption < AESCBC::Decryption
  def retained_block : Bytes
    @pending_block
  end

  def retained_bytesize : Int32
    @pending_bytesize
  end
end

private class FailingDecryptionCipher < AESCBC
  def decrypt_whole_blocks(chaining_block : Bytes, ciphertext : Bytes, plaintext : Bytes) : Nil
    raise RuntimeError.new("simulated decryption fault")
  end
end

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

      # Below smallest valid (0, 1, 15) and one step outside whole-block multiples (17, 31, 33).
      {0, 1, 15, 17, 31, 33}.each do |bytesize|
        cipher.decrypt(Bytes.new(bytesize), initialization_vector: initialization_vector).should be_nil
        cipher.decrypt(Bytes.new(bytesize), into: Bytes.new(bytesize), initialization_vector: initialization_vector).should be_nil
      end
    end

    context "at the boundary: smallest valid block counts for PKCS#7 and unpadded decryption" do
      it "decrypts 16 bytes with PKCS#7 and 0 or 16 bytes with padding: :none into a caller buffer" do
        cipher = AESCBC.new(Bytes.new(16, 7_u8))
        iv = Bytes.new(16, 3_u8)

        one_block = cipher.encrypt(Bytes.empty, initialization_vector: iv)
        pkcs7_out = Bytes.new(16, 0x5a_u8)
        cipher.decrypt(one_block, into: pkcs7_out, initialization_vector: iv).should eq(0)

        cipher.decrypt(Bytes.empty, into: Bytes.empty, initialization_vector: iv, padding: :none).should eq(0)
        cipher.decrypt(Bytes.empty, into: "".to_slice, initialization_vector: iv, padding: :none).should eq(0)
        cipher.decrypt(Bytes.empty, into: Bytes.empty, initialization_vector: iv, padding: :pkcs7).should be_nil
        cipher.decrypt(Bytes.new(1, 0xaa_u8), into: Bytes.empty, initialization_vector: iv, padding: :none).should be_nil

        unpadded_block = cipher.encrypt(Bytes.new(16, 0x42_u8), initialization_vector: iv, padding: :none)
        unpadded_out = Bytes.new(16, 0x5a_u8)
        cipher.decrypt(unpadded_block, into: unpadded_out, initialization_vector: iv, padding: :none).should eq(16)
        unpadded_out.should eq(Bytes.new(16, 0x42_u8))
      end

      it "accepts the documented empty read-only destination, \"\".to_slice, for empty ciphertext" do
        cipher = AESCBC.new(Bytes.new(16, 7_u8))
        iv = Bytes.new(16, 3_u8)
        empty_read_only = "".to_slice
        empty_read_only.read_only?.should be_true
        Bytes.empty.read_only?.should be_false

        cipher.decrypt(Bytes.empty, into: empty_read_only, initialization_vector: iv, padding: :pkcs7).should be_nil
        cipher.decrypt(Bytes.empty, into: empty_read_only, initialization_vector: iv, padding: :none).should eq(0)
      end
    end

    context "just past the boundary: malformed ciphertext lengths, empty PKCS#7, and read-only destinations" do
      it "wipes non-zero writable destination buffers to all zeros and returns nil for lengths 1, 15, 17 under PKCS#7 and padding: :none" do
        cipher = AESCBC.new(Bytes.new(16, 7_u8))
        iv = Bytes.new(16, 3_u8)

        {AESCBC::Padding::PKCS7, AESCBC::Padding::None}.each do |padding|
          {1, 15, 17}.each do |bytesize|
            matching_buffer = Bytes.new(bytesize, 0x5a_u8)
            matching_buffer.read_only?.should be_false
            cipher.decrypt(Bytes.new(bytesize, 0xaa_u8), into: matching_buffer, initialization_vector: iv, padding: padding).should be_nil
            matching_buffer.all?(0_u8).should be_true

            reusable_buffer = Bytes.new(32, 0x5a_u8)
            reusable_buffer.read_only?.should be_false
            cipher.decrypt(Bytes.new(bytesize, 0xaa_u8), into: reusable_buffer, initialization_vector: iv, padding: padding).should be_nil
            reusable_buffer.all?(0_u8).should be_true
          end
        end

        # Empty ciphertext under PKCS#7 also wipes a non-empty reusable destination buffer.
        pkcs7_reusable = Bytes.new(16, 0x5a_u8)
        cipher.decrypt(Bytes.empty, into: pkcs7_reusable, initialization_vector: iv, padding: :pkcs7).should be_nil
        pkcs7_reusable.all?(0_u8).should be_true

        # Wrong output buffer size on a valid whole-block ciphertext still raises OutputSizeMismatch.
        error = expect_raises(Beryl::Crypto::OutputSizeMismatch) do
          cipher.decrypt(Bytes.new(16), into: Bytes.new(15), initialization_vector: iv, padding: :none)
        end
        error.message.should eq("the buffer holds 15 bytes, the ciphertext 16")
      end

      it "raises ArgumentError without writing when given a non-empty read-only destination slice" do
        cipher = AESCBC.new(Bytes.new(16, 7_u8))
        iv = Bytes.new(16, 3_u8)
        valid_ciphertext = cipher.encrypt("message", initialization_vector: iv)

        # 1-byte read-only slice (smallest non-empty read-only boundary) backed by mutable storage we can inspect.
        one_byte_backing = Bytes[0x5a_u8]
        one_byte_ro = Bytes.new(one_byte_backing.to_unsafe, 1, read_only: true)
        one_byte_ro.read_only?.should be_true

        {AESCBC::Padding::PKCS7, AESCBC::Padding::None}.each do |padding|
          error = expect_raises(ArgumentError) do
            cipher.decrypt(Bytes.new(1, 0xaa_u8), into: one_byte_ro, initialization_vector: iv, padding: padding)
          end
          error.message.should eq("cannot write to a read-only output buffer")
          one_byte_backing.should eq(Bytes[0x5a_u8])
        end

        # 16-byte read-only String#to_slice across malformed lengths, empty PKCS#7, malformed padding, and valid ciphertext.
        malformed_block = Bytes.new(16, 0x41_u8)
        malformed_block[15] = 0_u8
        malformed_padding_ciphertext = cipher.encrypt(malformed_block, initialization_vector: iv, padding: :none)
        immutable_text = String.new(Bytes.new(16, 0x5a_u8))
        ro_destination = immutable_text.to_slice
        ro_destination.read_only?.should be_true
        expected_bytes = Bytes.new(16, 0x5a_u8)

        {
          {Bytes.empty, AESCBC::Padding::PKCS7},
          {Bytes.new(1, 0xaa_u8), AESCBC::Padding::PKCS7},
          {Bytes.new(15, 0xaa_u8), AESCBC::Padding::PKCS7},
          {Bytes.new(17, 0xaa_u8), AESCBC::Padding::PKCS7},
          {Bytes.new(1, 0xaa_u8), AESCBC::Padding::None},
          {Bytes.new(15, 0xaa_u8), AESCBC::Padding::None},
          {Bytes.new(17, 0xaa_u8), AESCBC::Padding::None},
          {malformed_padding_ciphertext, AESCBC::Padding::PKCS7},
          {valid_ciphertext, AESCBC::Padding::PKCS7},
          {valid_ciphertext, AESCBC::Padding::None},
        }.each do |ciphertext, padding|
          error = expect_raises(ArgumentError) do
            cipher.decrypt(ciphertext, into: ro_destination, initialization_vector: iv, padding: padding)
          end
          error.message.should eq("cannot write to a read-only output buffer")
          immutable_text.to_slice.should eq(expected_bytes)
        end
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
      iv = Bytes.new(16)
      malformed_block = Bytes.new(16, 0x41_u8)
      malformed_block[15] = 0_u8
      ciphertext = cipher.encrypt(malformed_block, initialization_vector: iv, padding: :none)
      padded_plaintext = Bytes.new(16, 0x5a_u8)

      cipher.decrypt(ciphertext, into: padded_plaintext, initialization_vector: iv).should be_nil
      padded_plaintext.should eq(Bytes.new(16, 0_u8))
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

  describe "#padded_bytesize" do
    it "returns the next multiple of 16, adding a whole block when already aligned" do
      cipher = AESCBC.new(Bytes.new(16))
      cipher.padded_bytesize(1).should eq(16)
      cipher.padded_bytesize(16).should eq(32)
    end

    context "at the boundary: smallest valid and largest plaintext whose padded ciphertext fits in Int32" do
      it "returns 16 for 0 bytes and 2,147,483,632 for Int32::MAX - 16" do
        cipher = AESCBC.new(Bytes.new(16))
        cipher.padded_bytesize(0).should eq(16)
        cipher.padded_bytesize(Int32::MAX - 16).should eq(2_147_483_632)
      end
    end

    context "just past the boundary: negative size or padded ciphertext exceeding Int32::MAX" do
      it "raises ArgumentError for -1 and MessageTooLong for Int32::MAX - 15 and Int32::MAX" do
        cipher = AESCBC.new(Bytes.new(16))
        neg_error = expect_raises(ArgumentError) { cipher.padded_bytesize(-1) }
        neg_error.message.should eq("plaintext byte count cannot be negative: -1")

        {Int32::MAX - 15, Int32::MAX}.each do |bytesize|
          error = expect_raises(Beryl::Crypto::MessageTooLong) { cipher.padded_bytesize(bytesize) }
          error.message.should eq("padded ciphertext length 2147483648 exceeds maximum slice size 2147483647")
        end
      end
    end
  end
end

describe Beryl::Crypto::Compatibility::AdvancedEncryptionStandardInCipherBlockChainingMode::Encryption do
  describe ".output_bytesize_for" do
    it "returns the complete block bytes emitted for buffered plus new bytes, as a UInt32" do
      AESCBC::Encryption.output_bytesize_for(5, 27).should be_a(UInt32)
      AESCBC::Encryption.output_bytesize_for(5, 27).should eq(32_u32)
    end

    context "at the boundary: zero bytes and largest chunk whose output fits in Int32::MAX" do
      it "emits 0 for 0+15 bytes and 2,147,483,632 for pending 15 + (Int32::MAX - 15) and pending 1 + (Int32::MAX - 1)" do
        AESCBC::Encryption.output_bytesize_for(0, 0).should eq(0_u32)
        AESCBC::Encryption.output_bytesize_for(0, 15).should eq(0_u32)
        AESCBC::Encryption.output_bytesize_for(15, Int32::MAX - 15).should eq(2_147_483_632_u32)
        AESCBC::Encryption.output_bytesize_for(1, Int32::MAX - 1).should eq(2_147_483_632_u32)
      end
    end

    context "just past the boundary: output exceeding Int32::MAX or invalid sizes" do
      it "raises MessageTooLong when whole output reaches 2,147,483,648 and ArgumentError for out-of-range inputs" do
        {
          {15, Int32::MAX - 14},
          {1, Int32::MAX},
        }.each do |pending_bytesize, input_bytesize|
          error = expect_raises(Beryl::Crypto::MessageTooLong) do
            AESCBC::Encryption.output_bytesize_for(pending_bytesize, input_bytesize)
          end
          error.message.should eq("CBC encryption chunk output of 2147483648 bytes exceeds maximum slice size 2147483647")
        end

        low_pending_error = expect_raises(ArgumentError) do
          AESCBC::Encryption.output_bytesize_for(-1, 0)
        end
        low_pending_error.message.should eq("pending byte count must be 0..15, not -1")

        high_pending_error = expect_raises(ArgumentError) do
          AESCBC::Encryption.output_bytesize_for(16, 0)
        end
        high_pending_error.message.should eq("pending byte count must be 0..15, not 16")

        negative_input_error = expect_raises(ArgumentError) do
          AESCBC::Encryption.output_bytesize_for(0, -1)
        end
        negative_input_error.message.should eq("input byte count cannot be negative: -1")
      end
    end
  end

  describe "#update" do
    it "emits completed ciphertext blocks and buffers trailing partial-block bytes" do
      cipher = AESCBC.new(Bytes.new(16, 1_u8))
      iv = Bytes.new(16, 2_u8)
      encryption = cipher.start_encryption(initialization_vector: iv)
      encryption.update(Bytes.new(10, 0x33_u8)).should be_empty
      part = encryption.update(Bytes.new(10, 0x33_u8))
      part.size.should eq(16)
      (part + encryption.final).should eq(cipher.encrypt(Bytes.new(20, 0x33_u8), initialization_vector: iv))
    end

    context "at the boundary: empty and single-block chunk updates" do
      it "returns empty for 0 and 15 bytes and emits 16 bytes at 16 bytes" do
        cipher = AESCBC.new(Bytes.new(16, 1_u8))
        encryption = cipher.start_encryption(initialization_vector: Bytes.new(16))
        encryption.update(Bytes.empty).should be_empty
        encryption.update(Bytes.new(15)).should be_empty
        encryption.update(Bytes.new(1)).size.should eq(16)
      end
    end

    context "just past the boundary: update after final" do
      it "raises StreamEnded with the exact message" do
        encryption = AESCBC.new(Bytes.new(16)).start_encryption(initialization_vector: Bytes.new(16))
        encryption.final
        error = expect_raises(Beryl::Crypto::StreamEnded) { encryption.update("more") }
        error.message.should eq("this CBC encryption has ended; start another")
      end
    end
  end
end

describe Beryl::Crypto::Compatibility::AdvancedEncryptionStandardInCipherBlockChainingMode::Decryption do
  describe ".output_bytesize_for" do
    it "holds back the last block for PKCS#7 and emits all complete blocks for padding: :none, as a UInt32" do
      AESCBC::Decryption.output_bytesize_for(16, 16, AESCBC::Padding::PKCS7).should be_a(UInt32)
      AESCBC::Decryption.output_bytesize_for(0, 16, AESCBC::Padding::None).should be_a(UInt32)
      AESCBC::Decryption.output_bytesize_for(16, 16, AESCBC::Padding::PKCS7).should eq(16_u32)
      AESCBC::Decryption.output_bytesize_for(0, 16, AESCBC::Padding::None).should eq(16_u32)
    end

    context "at the boundary: retained block pushes intermediate sum past Int32::MAX while emitted output fits" do
      it "emits 2,147,483,632 for PKCS#7 pending 16 + (Int32::MAX - 15) and for unpadded pending 15 + (Int32::MAX - 15)" do
        AESCBC::Decryption.output_bytesize_for(0, 0, AESCBC::Padding::PKCS7).should eq(0_u32)
        AESCBC::Decryption.output_bytesize_for(0, 16, AESCBC::Padding::PKCS7).should eq(0_u32)
        AESCBC::Decryption.output_bytesize_for(0, 0, AESCBC::Padding::None).should eq(0_u32)

        # 16 + 2,147,483,632 = 2,147,483,648 (exceeds Int32::MAX), yet holding back 16 bytes emits 2,147,483,632 <= Int32::MAX.
        AESCBC::Decryption.output_bytesize_for(16, Int32::MAX - 15, AESCBC::Padding::PKCS7).should eq(2_147_483_632_u32)
        AESCBC::Decryption.output_bytesize_for(15, Int32::MAX - 15, AESCBC::Padding::None).should eq(2_147_483_632_u32)
      end
    end

    context "just past the boundary: emitted output exceeding Int32::MAX or invalid sizes" do
      it "raises MessageTooLong one byte past the Int32::MAX output limit and ArgumentError for invalid counts" do
        {
          {16, Int32::MAX - 14, AESCBC::Padding::PKCS7},
          {15, Int32::MAX - 14, AESCBC::Padding::None},
        }.each do |pending_bytesize, input_bytesize, padding|
          error = expect_raises(Beryl::Crypto::MessageTooLong) do
            AESCBC::Decryption.output_bytesize_for(pending_bytesize, input_bytesize, padding)
          end
          error.message.should eq("CBC decryption chunk output of 2147483648 bytes exceeds maximum slice size 2147483647")
        end

        pkcs7_low_pending_error = expect_raises(ArgumentError) do
          AESCBC::Decryption.output_bytesize_for(-1, 0, AESCBC::Padding::PKCS7)
        end
        pkcs7_low_pending_error.message.should eq("pending byte count must be 0..16, not -1")

        none_low_pending_error = expect_raises(ArgumentError) do
          AESCBC::Decryption.output_bytesize_for(-1, 0, AESCBC::Padding::None)
        end
        none_low_pending_error.message.should eq("pending byte count must be 0..15, not -1")

        pkcs7_high_pending_error = expect_raises(ArgumentError) do
          AESCBC::Decryption.output_bytesize_for(17, 0, AESCBC::Padding::PKCS7)
        end
        pkcs7_high_pending_error.message.should eq("pending byte count must be 0..16, not 17")

        none_high_pending_error = expect_raises(ArgumentError) do
          AESCBC::Decryption.output_bytesize_for(16, 0, AESCBC::Padding::None)
        end
        none_high_pending_error.message.should eq("pending byte count must be 0..15, not 16")

        negative_input_error = expect_raises(ArgumentError) do
          AESCBC::Decryption.output_bytesize_for(0, -1, AESCBC::Padding::PKCS7)
        end
        negative_input_error.message.should eq("input byte count cannot be negative: -1")
      end
    end
  end

  describe "#update" do
    it "emits completed blocks and holds back the last block under PKCS#7" do
      cipher = AESCBC.new(Bytes.new(16, 4_u8))
      iv = Bytes.new(16, 5_u8)
      ciphertext = cipher.encrypt(Bytes.new(20, 0x22_u8), initialization_vector: iv)
      decryption = cipher.start_decryption(initialization_vector: iv)
      part = decryption.update(ciphertext)
      part.size.should eq(16)
      last = decryption.final || fail "expected valid PKCS#7 final block"
      (part + last).should eq(Bytes.new(20, 0x22_u8))
    end

    context "at the boundary: empty and single-block updates" do
      it "holds a single 16-byte PKCS#7 block for final and emits it immediately for padding: :none" do
        cipher = AESCBC.new(Bytes.new(16, 4_u8))
        iv = Bytes.new(16, 5_u8)
        pkcs7 = cipher.start_decryption(initialization_vector: iv)
        pkcs7.update(Bytes.empty).should be_empty
        pkcs7.update(cipher.encrypt(Bytes.empty, initialization_vector: iv)).should be_empty
        pkcs7.final.should eq(Bytes.empty)

        unpadded = cipher.start_decryption(initialization_vector: iv, padding: :none)
        unpadded.update(Bytes.empty).should be_empty
        unpadded.update(cipher.encrypt(Bytes.new(16, 0x11_u8), initialization_vector: iv, padding: :none)).should eq(Bytes.new(16, 0x11_u8))
        unpadded.final.should eq(Bytes.empty)
      end
    end

    context "just past the boundary: update after final" do
      it "raises StreamEnded with the exact message" do
        decryption = AESCBC.new(Bytes.new(16)).start_decryption(initialization_vector: Bytes.new(16))
        decryption.final
        error = expect_raises(Beryl::Crypto::StreamEnded) { decryption.update(Bytes.new(16)) }
        error.message.should eq("this CBC decryption has ended; start another")
      end
    end
  end

  describe "#final" do
    it "returns the unpadded trailing plaintext for PKCS#7 and wipes the retained block" do
      cipher = AESCBC.new(Bytes.new(16, 6_u8))
      iv = Bytes.new(16, 7_u8)
      decryption = InspectableDecryption.new(cipher, iv, AESCBC::Padding::PKCS7)
      decryption.update(cipher.encrypt("hello", initialization_vector: iv)).should be_empty
      decryption.retained_bytesize.should eq(16)
      decryption.retained_block.any? { |byte| byte != 0_u8 }.should be_true

      decryption.final.should eq("hello".to_slice)
      decryption.retained_bytesize.should eq(0)
      decryption.retained_block.all?(0_u8).should be_true
    end

    context "at the boundary: empty ciphertext under padding: :none vs padding: :pkcs7" do
      it "returns Bytes.empty for empty ciphertext with padding: :none and nil with padding: :pkcs7" do
        cipher = AESCBC.new(Bytes.new(16, 6_u8))
        iv = Bytes.new(16, 7_u8)
        cipher.start_decryption(initialization_vector: iv, padding: :none).final.should eq(Bytes.empty)
        cipher.start_decryption(initialization_vector: iv, padding: :pkcs7).final.should be_nil
      end
    end

    context "just past the boundary: malformed inputs, exceptional finalization, and calling final twice" do
      it "wipes retained bytes on malformed lengths (1, 15, 17), malformed padding, and exceptional finalization, and raises StreamEnded on a second final" do
        cipher = AESCBC.new(Bytes.new(16, 6_u8))
        iv = Bytes.new(16, 7_u8)

        # 1. Malformed lengths (1, 15, 17) under both paddings wipe the retained block and reset pending count.
        {AESCBC::Padding::PKCS7, AESCBC::Padding::None}.each do |padding|
          {1, 15, 17}.each do |bytesize|
            decryption = InspectableDecryption.new(cipher, iv, padding)
            decryption.update(Bytes.new(bytesize, 0xaa_u8))
            decryption.retained_bytesize.should eq(bytesize % 16)
            decryption.retained_block[0, bytesize % 16].all?(0xaa_u8).should be_true

            decryption.final.should be_nil
            decryption.retained_bytesize.should eq(0)
            decryption.retained_block.all?(0_u8).should be_true
          end
        end

        # 2. Malformed PKCS#7 padding wipes the retained block and resets pending count.
        malformed_block = cipher.encrypt(Bytes.new(16, 0_u8), initialization_vector: iv, padding: :none)
        bad_pad = InspectableDecryption.new(cipher, iv, AESCBC::Padding::PKCS7)
        bad_pad.update(malformed_block).should be_empty
        bad_pad.retained_bytesize.should eq(16)
        bad_pad.retained_block.any? { |byte| byte != 0_u8 }.should be_true
        bad_pad.final.should be_nil
        bad_pad.retained_bytesize.should eq(0)
        bad_pad.retained_block.all?(0_u8).should be_true

        # 3. An exception during finalization still runs ensure cleanup to zero retained bytes and reset pending count.
        failing_cipher = FailingDecryptionCipher.new(Bytes.new(16, 6_u8))
        faulting = InspectableDecryption.new(failing_cipher, iv, AESCBC::Padding::PKCS7)
        faulting.update(Bytes.new(16, 0xbb_u8)).should be_empty
        faulting.retained_bytesize.should eq(16)
        faulting.retained_block.all?(0xbb_u8).should be_true
        fault_error = expect_raises(RuntimeError) { faulting.final }
        fault_error.message.should eq("simulated decryption fault")
        faulting.retained_bytesize.should eq(0)
        faulting.retained_block.all?(0_u8).should be_true

        # 4. Calling final twice raises StreamEnded.
        decryption = cipher.start_decryption(initialization_vector: iv, padding: :none)
        decryption.final.should eq(Bytes.empty)
        error = expect_raises(Beryl::Crypto::StreamEnded) { decryption.final }
        error.message.should eq("this CBC decryption has ended; start another")
      end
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
