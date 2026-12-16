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

  describe "#encrypt" do
    it "encrypts plaintext and decrypts back under a 16-byte initial counter block" do
      cipher = AESCTR.new(KEY_128)
      iv = Bytes.new(16, 0x11_u8)
      ciphertext = cipher.encrypt("counter mode message", initial_counter_block: iv)
      ciphertext.size.should eq(20)
      cipher.decrypt(ciphertext, initial_counter_block: iv).should eq("counter mode message".to_slice)
    end

    context "at the boundary: exact 32-bit counter wrap fit and one block past it" do
      it "matches OpenSSL at 32 bytes before wrap and 48 bytes across the 32-bit carry" do
        cipher = AESCTR.new(KEY_128)
        before_wrap = "0123456789abcdef01234567fffffffe".hexbytes
        at_wrap = "0123456789abcdef01234567ffffffff".hexbytes
        expected_from_wrap = LIST_OF_CARRYING_COUNTERS[1][1].hexbytes

        two_blocks = cipher.encrypt(Bytes.new(32), initial_counter_block: before_wrap)
        two_blocks[16, 16].should eq(expected_from_wrap[0, 16])

        three_blocks = cipher.encrypt(Bytes.new(48), initial_counter_block: before_wrap)
        three_blocks[0, 32].should eq(two_blocks)
        three_blocks[16, 32].should eq(expected_from_wrap[0, 32])
        cipher.decrypt(three_blocks, initial_counter_block: before_wrap).should eq(Bytes.new(48))
        cipher.encrypt(Bytes.new(32), initial_counter_block: at_wrap).should eq(expected_from_wrap[0, 32])
      end
    end

    context "just past the boundary: wrong initial counter block or output buffer length" do
      it "raises NonceSizeMismatch for 15/17-byte counter blocks and OutputSizeMismatch for short/long buffers" do
        cipher = AESCTR.new(KEY_128)
        {15, 17}.each do |bytesize|
          error = expect_raises(Beryl::Crypto::NonceSizeMismatch) do
            cipher.encrypt("message", initial_counter_block: Bytes.new(bytesize))
          end
          error.message.should eq("a CTR initial counter block is 16 bytes, not #{bytesize}")
        end

        {6, 8}.each do |bytesize|
          error = expect_raises(Beryl::Crypto::OutputSizeMismatch) do
            cipher.encrypt("message", into: Bytes.new(bytesize), initial_counter_block: Bytes.new(16))
          end
          error.message.should eq("the ciphertext is 7 bytes, the buffer holds #{bytesize}")
        end
      end
    end
  end

  describe ".block_count_for" do
    it "returns the block count for whole and partial multi-block inputs as a UInt32" do
      AESCTR.block_count_for(37).should be_a(UInt32)
      AESCTR.block_count_for(32).should eq(2_u32)
      AESCTR.block_count_for(37).should eq(3_u32)
    end

    context "at the boundary: smallest valid and Int32::MAX-scale inputs" do
      it "counts 0, 1, 16, 17, the old Int32 overflow threshold, and Int32::MAX without overflowing" do
        AESCTR.block_count_for(0).should eq(0_u32)
        AESCTR.block_count_for(1).should eq(1_u32)
        AESCTR.block_count_for(16).should eq(1_u32)
        AESCTR.block_count_for(17).should eq(2_u32)

        # Largest whole-block input and largest byte count whose Int32 addition (remaining + 16) fit.
        AESCTR.block_count_for(Int32::MAX - 31).should eq(134_217_726_u32)
        AESCTR.block_count_for(Int32::MAX - 16).should eq(134_217_727_u32)

        # One block past Int32::MAX - 31 (and one byte past Int32::MAX - 16): 2,147,483,632 bytes.
        # Previously overflowed Int32 because (remaining + 16) reached 2,147,483,648.
        AESCTR.block_count_for(Int32::MAX - 15).should eq(134_217_727_u32)
        AESCTR.block_count_for(Int32::MAX - 14).should eq(134_217_728_u32)

        # Largest Crystal Bytes slice (Int32::MAX = 2,147,483,647 bytes -> 2^27 blocks).
        AESCTR.block_count_for(Int32::MAX).should eq(134_217_728_u32)
      end
    end

    context "just past the boundary: negative byte count" do
      it "raises ArgumentError with the exact message for -1" do
        error = expect_raises(ArgumentError) do
          AESCTR.block_count_for(-1)
        end
        error.message.should eq("remaining byte count cannot be negative: -1")
      end
    end
  end

  describe ".step_for" do
    it "returns the full remaining step when the low 32-bit counter does not wrap, both counts as UInt32" do
      typeof(AESCTR.step_for(48, 0_u64)).should eq(Tuple(UInt32, UInt32))
      AESCTR.step_for(48, 0_u64).should eq({3_u32, 48_u32})
    end

    context "at the boundary: largest input whose block count fits before the 32-bit wrap and one block past it" do
      it "handles 0 bytes, exact 32-bit wrap fit, and splitting one block past the wrap up to Int32::MAX" do
        AESCTR.step_for(0, UInt64::MAX).should eq({0_u32, 0_u32})
        AESCTR.step_for(Int32::MAX, UInt64::MAX).should eq({1_u32, 16_u32})

        # Small-scale wrap boundary: 2 blocks fit before low-32 wrap (32 bytes); 1 block past (48 bytes) splits.
        AESCTR.step_for(32, 0xffff_fffe_u64).should eq({2_u32, 32_u32})
        first_blocks, first_bytes = AESCTR.step_for(48, 0xffff_fffe_u64)
        first_blocks.should eq(2_u32)
        first_bytes.should eq(32_u32)
        AESCTR.step_for(48 - first_bytes.to_i32, 0xffff_fffe_u64 &+ first_blocks).should eq({1_u32, 16_u32})

        # Int32::MAX-scale exact fit before low-32 wrap:
        # 2,147,483,632 bytes (134,217,727 blocks) at counter_low = 0xf800_0001 fits in one step.
        AESCTR.step_for(Int32::MAX - 15, 0xf800_0001_u64).should eq({134_217_727_u32, (Int32::MAX - 15).to_u32})
        # Largest Bytes slice (Int32::MAX = 2,147,483,647 bytes, 134,217,728 blocks) fits in one step at 0xf800_0000.
        AESCTR.step_for(Int32::MAX, 0xf800_0000_u64).should eq({134_217_728_u32, Int32::MAX.to_u32})

        # One block past blocks_before_wrap at Int32::MAX scale (counter_low = 0xf800_0001 allows 134,217,727 blocks):
        # splits cleanly at 2,147,483,632 bytes, carries into bit 32, and finishes the trailing 15 bytes in step 2.
        step1_blocks, step1_bytes = AESCTR.step_for(Int32::MAX, 0xf800_0001_u64)
        step1_blocks.should eq(134_217_727_u32)
        step1_bytes.should eq((Int32::MAX - 15).to_u32)
        next_counter_low = 0xf800_0001_u64 &+ step1_blocks
        next_counter_low.should eq(0x1_0000_0000_u64)
        AESCTR.step_for(Int32::MAX - step1_bytes.to_i32, next_counter_low).should eq({1_u32, 15_u32})
      end
    end

    context "just past the boundary: negative byte count" do
      it "raises ArgumentError with the exact message for -1" do
        error = expect_raises(ArgumentError) do
          AESCTR.step_for(-1, 0_u64)
        end
        error.message.should eq("remaining byte count cannot be negative: -1")
      end
    end
  end

  it "is reached as Compatibility::AESCTR" do
    AESCTR.should eq(Beryl::Crypto::Compatibility::AdvancedEncryptionStandardInCounterMode)
  end
end
