require "../../../spec_helper"

private alias AESCTR = Beryl::Crypto::Compatibility::AESCTR

private KEY_128 = "000102030405060708090a0b0c0d0e0f".hexbytes

# The keystream (the encryption of 48 zero bytes) from four initial counter
# blocks around the places the counter carries, under KEY_128. Computed with
# OpenSSL 4.1.1: `head -c 48 /dev/zero | openssl enc -aes-128-ctr -K <key> -iv <block>`.
# {initial counter block, keystream of three blocks}
private LIST_OF_CARRYING_COUNTERS = [
  # 2^128 − 1, then 0 and 1: the whole counter wraps (SP 800-38A B.1 counts
  # modulo 2^128; OpenSSL's aes-*-ctr does the same).
  {"ffffffffffffffffffffffffffffffff",
   "3c441f32ce07822364d7a2990e50bb13c6a13b37878f5b826f4f8162a1c8d8797346139595c0b41e497bbde365f42d0a"},
  # The low 32 bits wrap and carry into the bytes above them.
  {"0123456789abcdef01234567ffffffff",
   "9db2aba72c0a97dc0a9cb7d72da825dc8520ac121b16f6e3c2bab78d3afa93e07d622bf8ef7206e4048fbca6b61d61f5"},
  # The low 64 bits wrap and carry into the high 64.
  {"0123456789abcdefffffffffffffffff",
   "7e1c1530745987a52bf39cf230cc629617cc3eed19e116bd4a042ac83dc428a67de9e1b54d9a8095f78b2ebab23dcf35"},
  # Nothing carries.
  {"00000000000000000000000000000000",
   "c6a13b37878f5b826f4f8162a1c8d8797346139595c0b41e497bbde365f42d0a49d68753999ba68ce3897a686081b09d"},
]

private def message_of_every_byte_value(bytesize : Int32) : Bytes
  Bytes.new(bytesize) { |index| (index % 251).to_u8 }
end

describe Beryl::Crypto::Compatibility::AdvancedEncryptionStandardInCounterMode do
  describe ".new" do
    it "accepts a key of 16, 24 and 32 bytes (FIPS 197)" do
      {16, 24, 32}.each do |key_bytesize|
        cipher = AESCTR.new(Bytes.new(key_bytesize, 7_u8))
        cipher.encrypt("message", initial_counter_block: Bytes.new(16)).size.should eq(7)
      end
    end

    it "raises KeySizeMismatch for a key of 15 or 33 bytes" do
      expect_raises(Beryl::Crypto::KeySizeMismatch, "an AES key is 16, 24 or 32 bytes, not 15") do
        AESCTR.new(Bytes.new(15))
      end
      expect_raises(Beryl::Crypto::KeySizeMismatch, "an AES key is 16, 24 or 32 bytes, not 33") do
        AESCTR.new(Bytes.new(33))
      end
    end
  end

  describe "#encrypt and #decrypt" do
    it "accepts an initial counter block of 16 bytes and raises NonceSizeMismatch for 15 or 17" do
      cipher = AESCTR.new(KEY_128)
      cipher.encrypt("message", initial_counter_block: Bytes.new(16)).size.should eq(7)
      {15, 17}.each do |bytesize|
        expect_raises(Beryl::Crypto::NonceSizeMismatch, "a CTR initial counter block is 16 bytes, not #{bytesize}") do
          cipher.encrypt("message", initial_counter_block: Bytes.new(bytesize))
        end
        expect_raises(Beryl::Crypto::NonceSizeMismatch, "a CTR initial counter block is 16 bytes, not #{bytesize}") do
          cipher.decrypt("message".to_slice, initial_counter_block: Bytes.new(bytesize))
        end
        expect_raises(Beryl::Crypto::NonceSizeMismatch, "a CTR initial counter block is 16 bytes, not #{bytesize}") do
          cipher.start_encryption(initial_counter_block: Bytes.new(bytesize))
        end
      end
    end

    it "returns an empty ciphertext for an empty message, and an empty plaintext for it" do
      cipher = AESCTR.new(KEY_128)
      cipher.encrypt(Bytes.empty, initial_counter_block: Bytes.new(16)).should be_empty
      cipher.decrypt(Bytes.empty, initial_counter_block: Bytes.new(16)).should be_empty
    end

    it "returns the message for every length from 0 to 100 bytes and every key size" do
      {16, 24, 32}.each do |key_bytesize|
        cipher = AESCTR.new(Random::Secure.random_bytes(key_bytesize))
        initial_counter_block = Random::Secure.random_bytes(16)
        (0..100).each do |bytesize|
          message = Random::Secure.random_bytes(bytesize)
          ciphertext = cipher.encrypt(message, initial_counter_block: initial_counter_block)
          ciphertext.size.should eq(bytesize)
          cipher.decrypt(ciphertext, initial_counter_block: initial_counter_block).should eq(message)
        end
      end
    end

    LIST_OF_CARRYING_COUNTERS.each do |initial_counter_block_hex, keystream_hex|
      it "counts on from #{initial_counter_block_hex} as one 128-bit number, as OpenSSL does" do
        cipher = AESCTR.new(KEY_128)
        initial_counter_block = initial_counter_block_hex.hexbytes
        cipher.encrypt(Bytes.new(48), initial_counter_block: initial_counter_block).hexstring.should eq(keystream_hex)
        # A last block that is not full takes the start of its keystream block.
        cipher.encrypt(Bytes.new(37), initial_counter_block: initial_counter_block).hexstring.should eq(keystream_hex[0, 74])
      end
    end

    it "leaves the caller's initial counter block as it was" do
      initial_counter_block = "ffffffffffffffffffffffffffffffff".hexbytes
      AESCTR.new(KEY_128).encrypt(Bytes.new(48), initial_counter_block: initial_counter_block)
      initial_counter_block.hexstring.should eq("ffffffffffffffffffffffffffffffff")
    end

    it "raises OutputSizeMismatch when the into: buffer is one byte short or one byte long" do
      cipher = AESCTR.new(KEY_128)
      cipher.encrypt("message", into: Bytes.new(7), initial_counter_block: Bytes.new(16))
      {6, 8}.each do |bytesize|
        expect_raises(Beryl::Crypto::OutputSizeMismatch, "the ciphertext is 7 bytes, the buffer holds #{bytesize}") do
          cipher.encrypt("message", into: Bytes.new(bytesize), initial_counter_block: Bytes.new(16))
        end
      end
    end
  end

  describe "#start_encryption" do
    it "gives what #encrypt gives for every split of a 64-byte message into two parts" do
      {16, 24, 32}.each do |key_bytesize|
        cipher = AESCTR.new(Random::Secure.random_bytes(key_bytesize))
        initial_counter_block = Random::Secure.random_bytes(16)
        message = message_of_every_byte_value(64)
        expected = cipher.encrypt(message, initial_counter_block: initial_counter_block)
        (0..64).each do |split|
          stream = cipher.start_encryption(initial_counter_block: initial_counter_block)
          (stream.update(message[0, split]) + stream.update(message[split, 64 - split]) + stream.final).should eq(expected)
        end
      end
    end

    it "gives what #encrypt gives fed one byte at a time across the 2^128 wrap" do
      cipher = AESCTR.new(KEY_128)
      initial_counter_block = "ffffffffffffffffffffffffffffffff".hexbytes
      stream = cipher.start_decryption(initial_counter_block: initial_counter_block)
      keystream = Bytes.new(48)
      48.times { |index| stream.update(Bytes[0_u8], into: keystream[index, 1]) }
      stream.final.should be_empty
      keystream.hexstring.should eq(LIST_OF_CARRYING_COUNTERS[0][1])
    end

    it "returns no bytes for an empty part, and from final" do
      stream = AESCTR.new(KEY_128).start_encryption(initial_counter_block: Bytes.new(16))
      stream.update(Bytes.empty).should be_empty
      stream.final.should be_empty
    end

    it "raises StreamEnded for update or final after final" do
      stream = AESCTR.new(KEY_128).start_encryption(initial_counter_block: Bytes.new(16))
      stream.update("message")
      stream.final
      expect_raises(Beryl::Crypto::StreamEnded, "this CTR stream has ended") { stream.update("more") }
      expect_raises(Beryl::Crypto::StreamEnded, "this CTR stream has ended") { stream.final }
    end

    it "raises OutputSizeMismatch when the into: buffer of a part is one byte short or one byte long" do
      stream = AESCTR.new(KEY_128).start_encryption(initial_counter_block: Bytes.new(16))
      {6, 8}.each do |bytesize|
        expect_raises(Beryl::Crypto::OutputSizeMismatch, "the output is 7 bytes, the buffer holds #{bytesize}") do
          stream.update("message", into: Bytes.new(bytesize))
        end
      end
    end
  end

  it "is reached as Compatibility::AESCTR" do
    AESCTR.should eq(Beryl::Crypto::Compatibility::AdvancedEncryptionStandardInCounterMode)
  end
end
