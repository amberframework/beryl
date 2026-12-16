require "../../../spec_helper"

describe Beryl::Crypto::V1::AESGCM do
  describe ".new" do
    it "accepts tag sizes 4, 8, 12, 13, 14, 15, and 16 bytes" do
      key = Bytes.new(16) { |index| (index + 1).to_u8 }
      nonce = Bytes.new(12) { |index| (index + 0x10).to_u8 }
      plaintext = "sp800-38d tag size".to_slice

      {4, 8, 12, 13, 14, 15, 16}.each do |tag_bytesize|
        cipher = Beryl::Crypto::V1::AESGCM.new(key, tag_bytesize: tag_bytesize)
        cipher.tag_bytesize.should eq(tag_bytesize)
        sealed = cipher.encrypt(plaintext, nonce: nonce, associated_data: "aad")
        sealed.size.should eq(plaintext.size + tag_bytesize)
        cipher.decrypt(sealed, nonce: nonce, associated_data: "aad").should eq(plaintext)
      end
    end

    context "at the boundary: smallest (4-byte) and largest (16-byte) valid tag sizes" do
      it "accepts 4-byte and 16-byte tags on empty plaintexts" do
        key = Bytes.new(16) { |index| (index + 1).to_u8 }
        nonce = Bytes.new(12) { |index| (index + 0x10).to_u8 }

        {4, 16}.each do |tag_bytesize|
          cipher = Beryl::Crypto::V1::AESGCM.new(key, tag_bytesize: tag_bytesize)
          sealed = cipher.encrypt(Bytes.empty, nonce: nonce, associated_data: "aad")
          sealed.size.should eq(tag_bytesize)
          cipher.decrypt(sealed, nonce: nonce, associated_data: "aad").should eq(Bytes.empty)
        end
      end
    end

    context "just past the boundary: unsupported tag sizes" do
      it "refuses every step outside {4, 8, 12, 13, 14, 15, 16} with TagSizeNotSupported and exact message" do
        key = Bytes.new(16) { |index| (index + 1).to_u8 }

        {-1, 0, 3, 5, 7, 9, 11, 17}.each do |bad_tag_bytesize|
          error = expect_raises(Beryl::Crypto::TagSizeNotSupported) do
            Beryl::Crypto::V1::AESGCM.new(key, tag_bytesize: bad_tag_bytesize)
          end
          error.message.should eq("a GCM tag is 16, 15, 14, 13, 12, 8, 4 bytes, not #{bad_tag_bytesize}")
        end
      end
    end
  end
end

describe Beryl::Crypto::V1::AuthenticatedEncryption do
  describe "#encrypt" do
    it "encrypts standard messages with 12-byte and 16-byte tags above short-tag packet caps" do
      key = Bytes.new(32) { |index| (index + 0x50).to_u8 }
      nonce = Bytes.new(12) { |index| (index + 0x60).to_u8 }

      {12, 16}.each do |standard_tag|
        standard_cipher = Beryl::Crypto::V1::AESGCM.new(key, tag_bytesize: standard_tag)
        large = Bytes.new(32_769, 0x56_u8)
        sealed = standard_cipher.encrypt(large, nonce: nonce)
        standard_cipher.decrypt(sealed, nonce: nonce).should eq(large)
      end
    end

    context "at the boundary: Appendix C packet caps (1,024 / 32,768 bytes) and §8.3 2^32 mixed/non-12-byte nonces" do
      it "accepts 0 and exact 1,024 combined bytes for 4-byte tags and 32,768 combined bytes for 8-byte tags" do
        key4 = Bytes.new(16) { |index| (index + 0x20).to_u8 }
        nonce4 = Bytes.new(12) { |index| (index + 0x30).to_u8 }
        cipher4 = Beryl::Crypto::V1::AESGCM.new(key4, tag_bytesize: 4)

        [{0, 0}, {1024, 0}, {0, 1024}, {600, 424}].each do |plaintext_size, aad_size|
          plaintext = Bytes.new(plaintext_size, 0x41_u8)
          aad = Bytes.new(aad_size, 0x42_u8)
          sealed = cipher4.encrypt(plaintext, nonce: nonce4, associated_data: aad)
          cipher4.decrypt(sealed, nonce: nonce4, associated_data: aad).should eq(plaintext)
          cipher4.authentic?(sealed, nonce: nonce4, associated_data: aad).should be_true
        end

        key8 = Bytes.new(32) { |index| (index + 0x50).to_u8 }
        nonce8 = Bytes.new(12) { |index| (index + 0x60).to_u8 }
        cipher8 = Beryl::Crypto::V1::AESGCM.new(key8, tag_bytesize: 8)

        [{32_768, 0}, {0, 32_768}, {20_000, 12_768}].each do |plaintext_size, aad_size|
          plaintext = Bytes.new(plaintext_size, 0x51_u8)
          aad = Bytes.new(aad_size, 0x52_u8)
          sealed = cipher8.encrypt(plaintext, nonce: nonce8, associated_data: aad)
          cipher8.decrypt(sealed, nonce: nonce8, associated_data: aad).should eq(plaintext)
          cipher8.authentic?(sealed, nonce: nonce8, associated_data: aad).should be_true
        end
      end

      it "accepts up to 2^32 aggregate encryptions across mixed nonce lengths and preserves the pure 12-byte exception (§8.3)" do
        key = Bytes.new(16) { |index| (index + 0x70).to_u8 }
        nonce_11 = Bytes.new(11, 0x71_u8)
        nonce_13 = Bytes.new(13, 0x72_u8)
        nonce_12 = Bytes.new(12, 0x74_u8)

        # Non-12-byte nonces followed by a final 12-byte nonce up to exact 2^32.
        mixed_after = Beryl::Crypto::V1::AESGCM.new(key)
        mixed_after.non_standard_nonce_encryption_count_for_spec = (1_u64 << 32) - 2_u64
        sealed_first = mixed_after.encrypt("first", nonce: nonce_11) # 2^32 - 1 (counts once)
        sealed_last = mixed_after.encrypt("last12", nonce: nonce_12) # 2^32
        mixed_after.decrypt(sealed_first, nonce: nonce_11).should eq("first".to_slice)
        mixed_after.decrypt(sealed_last, nonce: nonce_12).should eq("last12".to_slice)

        # 2^32 - 1 pure 12-byte encryptions followed by a final non-12-byte encryption up to exact 2^32.
        mixed_before = Beryl::Crypto::V1::AESGCM.new(key)
        mixed_before.encryption_count_for_spec = (1_u64 << 32) - 1_u64
        sealed_13 = mixed_before.encrypt("final13", nonce: nonce_13) # 2^32
        mixed_before.decrypt(sealed_13, nonce: nonce_13).should eq("final13".to_slice)

        # Pure 12-byte-only instance remains exempt past 2^32.
        pure_12 = Beryl::Crypto::V1::AESGCM.new(key)
        pure_12.encryption_count_for_spec = 1_u64 << 32
        sealed_pure = pure_12.encrypt("pure12", nonce: nonce_12)
        pure_12.decrypt(sealed_pure, nonce: nonce_12).should eq("pure12".to_slice)
      end
    end

    context "just past the boundary: 1 byte over Appendix C caps, Int32::MAX overflow, and 2^32 + 1 aggregate encryptions" do
      it "refuses 1,025 bytes (4-byte tag), 32,769 bytes (8-byte tag), and Int32::MAX slices before allocation with MessageTooLong" do
        key4 = Bytes.new(16) { |index| (index + 0x20).to_u8 }
        nonce4 = Bytes.new(12) { |index| (index + 0x30).to_u8 }
        cipher4 = Beryl::Crypto::V1::AESGCM.new(key4, tag_bytesize: 4)
        expected_4 = "AES-GCM with a 4-byte tag takes at most 1024 bytes of message and associated data, not 1025"

        [{1025, 0}, {0, 1025}, {600, 425}].each do |plaintext_size, aad_size|
          plaintext = Bytes.new(plaintext_size, 0x43_u8)
          aad = Bytes.new(aad_size, 0x44_u8)

          error = expect_raises(Beryl::Crypto::MessageTooLong) do
            cipher4.encrypt(plaintext, nonce: nonce4, associated_data: aad)
          end
          error.message.should eq(expected_4)

          error = expect_raises(Beryl::Crypto::MessageTooLong) do
            cipher4.encrypt(plaintext, into: Bytes.new(plaintext_size + 4), nonce: nonce4, associated_data: aad)
          end
          error.message.should eq(expected_4)
        end

        key8 = Bytes.new(32) { |index| (index + 0x50).to_u8 }
        nonce8 = Bytes.new(12) { |index| (index + 0x60).to_u8 }
        cipher8 = Beryl::Crypto::V1::AESGCM.new(key8, tag_bytesize: 8)
        expected_8 = "AES-GCM with an 8-byte tag takes at most 32768 bytes of message and associated data, not 32769"

        [{32_769, 0}, {0, 32_769}, {20_000, 12_769}].each do |plaintext_size, aad_size|
          plaintext = Bytes.new(plaintext_size, 0x53_u8)
          aad = Bytes.new(aad_size, 0x54_u8)

          error = expect_raises(Beryl::Crypto::MessageTooLong) do
            cipher8.encrypt(plaintext, nonce: nonce8, associated_data: aad)
          end
          error.message.should eq(expected_8)
        end

        # Overflow-safe pre-allocation rejection: synthetic Int32::MAX slices
        # combined with nonempty AAD (widened Int64 length strictly > Int32::MAX)
        # are rejected before allocation for both 4-byte and 8-byte tags.
        huge_slice = Slice.new(Pointer(UInt8).null, Int32::MAX)
        aad_100 = Bytes.new(100, 0x11_u8)
        widened_encrypt = Int32::MAX.to_i64 + aad_100.size

        [{cipher4, 4, "a", 1024, nonce4}, {cipher8, 8, "an", 32_768, nonce8}].each do |short_cipher, tag_size, article, cap, short_nonce|
          expected_huge = "AES-GCM with #{article} #{tag_size}-byte tag takes at most #{cap} bytes of message and associated data, not #{widened_encrypt}"
          error = expect_raises(Beryl::Crypto::MessageTooLong) do
            short_cipher.encrypt(huge_slice, nonce: short_nonce, associated_data: aad_100)
          end
          error.message.should eq(expected_huge)

          error = expect_raises(Beryl::Crypto::MessageTooLong) do
            short_cipher.encrypt(huge_slice, into: Bytes.empty, nonce: short_nonce, associated_data: aad_100)
          end
          error.message.should eq(expected_huge)
        end

        # Shared AEAD output-size edges at exact Int32::MAX and Int32::MAX + 1:
        # for a 16-byte tag, Int32::MAX - 16 (2,147,483,631) is the largest
        # valid plaintext length and Int32::MAX - 15 (2,147,483,632) is the
        # first invalid length.
        Beryl::Crypto::V1::AuthenticatedEncryption.checked_encrypted_bytesize(Int32::MAX - 16, 16).should eq(Int32::MAX)
        error = expect_raises(Beryl::Crypto::MessageTooLong) do
          Beryl::Crypto::V1::AuthenticatedEncryption.checked_encrypted_bytesize(Int32::MAX - 15, 16)
        end
        error.message.should eq("the encrypted message is #{Int32::MAX.to_i64 + 1} bytes, which exceeds the largest slice size")

        cipher16 = Beryl::Crypto::V1::AESGCM.new(key8)
        max_valid_plaintext = Slice.new(Pointer(UInt8).null, Int32::MAX - 16)
        first_invalid_plaintext = Slice.new(Pointer(UInt8).null, Int32::MAX - 15)

        error = expect_raises(Beryl::Crypto::MessageTooLong) do
          cipher16.encrypt(first_invalid_plaintext, nonce: nonce8)
        end
        error.message.should eq("the encrypted message is #{Int32::MAX.to_i64 + 1} bytes, which exceeds the largest slice size")

        error = expect_raises(Beryl::Crypto::OutputSizeMismatch) do
          cipher16.encrypt(max_valid_plaintext, into: Bytes.empty, nonce: nonce8)
        end
        error.message.should eq("the encrypted message is #{Int32::MAX} bytes, the buffer holds 0")

        error = expect_raises(Beryl::Crypto::OutputSizeMismatch) do
          cipher16.encrypt(first_invalid_plaintext, into: Bytes.empty, nonce: nonce8)
        end
        error.message.should eq("the encrypted message is #{Int32::MAX.to_i64 + 1} bytes, the buffer holds 0")
      end

      it "refuses the (2^32 + 1)th encryption for every nonce length in both mixed orders with InvocationLimitReached (§8.3)" do
        key = Bytes.new(16) { |index| (index + 0x70).to_u8 }
        nonce_1 = Bytes[0x73_u8]
        nonce_11 = Bytes.new(11, 0x71_u8)
        nonce_13 = Bytes.new(13, 0x72_u8)
        nonce_12 = Bytes.new(12, 0x74_u8)
        expected_limit_error = "AES-GCM allows at most 4294967296 encryptions under one key once a non-12-byte nonce is used (SP 800-38D §8.3)"

        # Order A: non-12-byte nonce already seen, reaching 2^32 via a 12-byte nonce;
        # next encryption fails for BOTH 12-byte and non-12-byte nonces.
        cipher_a = Beryl::Crypto::V1::AESGCM.new(key)
        cipher_a.non_standard_nonce_encryption_count_for_spec = (1_u64 << 32) - 2_u64
        sealed_first = cipher_a.encrypt("first", nonce: nonce_11)
        sealed_second = cipher_a.encrypt("second", nonce: nonce_12)

        {nonce_12, nonce_1, nonce_11, nonce_13}.each do |any_nonce|
          error = expect_raises(Beryl::Crypto::InvocationLimitReached) do
            cipher_a.encrypt("over", nonce: any_nonce)
          end
          error.message.should eq(expected_limit_error)

          error = expect_raises(Beryl::Crypto::InvocationLimitReached) do
            cipher_a.encrypt("over", into: Bytes.new(4 + 16), nonce: any_nonce)
          end
          error.message.should eq(expected_limit_error)
        end
        cipher_a.decrypt(sealed_first, nonce: nonce_11).should eq("first".to_slice)
        cipher_a.decrypt(sealed_second, nonce: nonce_12).should eq("second".to_slice)

        # Order B: 2^32 - 1 pure 12-byte encryptions, then 1 non-12-byte encryption reaches 2^32;
        # next encryption fails for BOTH 12-byte and non-12-byte nonces.
        cipher_b = Beryl::Crypto::V1::AESGCM.new(key)
        cipher_b.encryption_count_for_spec = (1_u64 << 32) - 1_u64
        sealed_b = cipher_b.encrypt("final", nonce: nonce_13)
        {nonce_12, nonce_1, nonce_11, nonce_13}.each do |any_nonce|
          error = expect_raises(Beryl::Crypto::InvocationLimitReached) do
            cipher_b.encrypt("over", nonce: any_nonce)
          end
          error.message.should eq(expected_limit_error)
        end
        cipher_b.decrypt(sealed_b, nonce: nonce_13).should eq("final".to_slice)

        # Order C: 2^32 pure 12-byte encryptions already occurred; introducing a non-12-byte
        # nonce fails immediately with InvocationLimitReached.
        cipher_c = Beryl::Crypto::V1::AESGCM.new(key)
        cipher_c.encryption_count_for_spec = 1_u64 << 32
        error = expect_raises(Beryl::Crypto::InvocationLimitReached) do
          cipher_c.encrypt("over", nonce: nonce_11)
        end
        error.message.should eq(expected_limit_error)
      end
    end
  end

  describe "#decrypt" do
    it "decrypts authenticated short-tag ciphertexts within Appendix C limits" do
      key = Bytes.new(16) { |index| (index + 0x20).to_u8 }
      nonce = Bytes.new(12) { |index| (index + 0x30).to_u8 }
      cipher = Beryl::Crypto::V1::AESGCM.new(key, tag_bytesize: 4)
      sealed = cipher.encrypt("ok", nonce: nonce)
      cipher.decrypt(sealed, nonce: nonce).should eq("ok".to_slice)
    end

    context "at the boundary: exact 2^11 (4-byte tag) and 2^32 (8-byte tag) decryption counts" do
      it "permits exact 2,048 decryptions for 4-byte tags and exact 2^32 decryptions for 8-byte tags" do
        key4 = Bytes.new(16) { |index| (index + 0x20).to_u8 }
        nonce4 = Bytes.new(12) { |index| (index + 0x30).to_u8 }
        fresh = Beryl::Crypto::V1::AESGCM.new(key4, tag_bytesize: 4)
        sealed_short = fresh.encrypt("ok", nonce: nonce4)
        2048.times do
          fresh.decrypt(sealed_short, nonce: nonce4).should eq("ok".to_slice)
        end

        key8 = Bytes.new(32) { |index| (index + 0x50).to_u8 }
        nonce8 = Bytes.new(12) { |index| (index + 0x60).to_u8 }
        cipher8 = Beryl::Crypto::V1::AESGCM.new(key8, tag_bytesize: 8)
        sealed_64 = cipher8.encrypt("64-bit tag", nonce: nonce8)
        cipher8.short_tag_decryption_count_for_spec = (1_u64 << 32) - 1_u64
        cipher8.decrypt(sealed_64, nonce: nonce8).should eq("64-bit tag".to_slice)
      end
    end

    context "just past the boundary: oversized short-tag packets and exceeding Appendix C decryption counts" do
      it "refuses oversized packets before allocation, refuses (limit + 1)th decryptions, and zeroes caller into: buffers on both errors" do
        key4 = Bytes.new(16) { |index| (index + 0x20).to_u8 }
        nonce4 = Bytes.new(12) { |index| (index + 0x30).to_u8 }
        cipher4 = Beryl::Crypto::V1::AESGCM.new(key4, tag_bytesize: 4)
        expected_4 = "AES-GCM with a 4-byte tag takes at most 1024 bytes of message and associated data, not 1025"

        [{1025, 0}, {0, 1025}, {600, 425}].each do |plaintext_size, aad_size|
          aad = Bytes.new(aad_size, 0x44_u8)
          fake_sealed = Bytes.new(plaintext_size + 4, 0x45_u8)

          error = expect_raises(Beryl::Crypto::MessageTooLong) do
            cipher4.decrypt(fake_sealed, nonce: nonce4, associated_data: aad)
          end
          error.message.should eq(expected_4)

          marker = Bytes.new(plaintext_size, 0xA5_u8)
          error = expect_raises(Beryl::Crypto::MessageTooLong) do
            cipher4.decrypt(fake_sealed, into: marker, nonce: nonce4, associated_data: aad)
          end
          error.message.should eq(expected_4)
          marker.all?(&.zero?).should be_true
        end

        # Pre-allocation overflow-safe rejection on allocating decrypt for both
        # 4-byte and 8-byte tags with nonempty AAD exceeding Int32::MAX combined.
        huge_sealed = Slice.new(Pointer(UInt8).null, Int32::MAX)
        aad_100 = Bytes.new(100, 0x11_u8)
        error = expect_raises(Beryl::Crypto::MessageTooLong) do
          cipher4.decrypt(huge_sealed, nonce: nonce4, associated_data: aad_100)
        end
        error.message.should eq("AES-GCM with a 4-byte tag takes at most 1024 bytes of message and associated data, not #{Int32::MAX.to_i64 - 4 + 100}")

        cipher8_huge = Beryl::Crypto::V1::AESGCM.new(Bytes.new(32, 0x51_u8), tag_bytesize: 8)
        error = expect_raises(Beryl::Crypto::MessageTooLong) do
          cipher8_huge.decrypt(huge_sealed, nonce: nonce4, associated_data: aad_100)
        end
        error.message.should eq("AES-GCM with an 8-byte tag takes at most 32768 bytes of message and associated data, not #{Int32::MAX.to_i64 - 8 + 100}")

        # 2,049th decryption (4-byte tag) after end-to-end 2,048 decryptions.
        fresh = Beryl::Crypto::V1::AESGCM.new(key4, tag_bytesize: 4)
        sealed_short = fresh.encrypt("ok", nonce: nonce4)
        2048.times do
          fresh.decrypt(sealed_short, nonce: nonce4).should eq("ok".to_slice)
        end
        expected_limit_4 = "AES-GCM with a 4-byte tag allows at most 2048 decryptions under one key (SP 800-38D Appendix C)"
        error = expect_raises(Beryl::Crypto::InvocationLimitReached) do
          fresh.decrypt(sealed_short, nonce: nonce4)
        end
        error.message.should eq(expected_limit_4)

        limit_marker_4 = Bytes.new(2, 0xA5_u8)
        error = expect_raises(Beryl::Crypto::InvocationLimitReached) do
          fresh.decrypt(sealed_short, into: limit_marker_4, nonce: nonce4)
        end
        error.message.should eq(expected_limit_4)
        limit_marker_4.all?(&.zero?).should be_true

        # Forged tag attempts and authentic? consume the budget; oversized
        # packets rejected before GHASH do not.
        counted = Beryl::Crypto::V1::AESGCM.new(key4, tag_bytesize: 4)
        counted.short_tag_decryption_count_for_spec = 2046_u64
        forged = sealed_short.dup
        forged[-1] ^= 0x01_u8
        counted.decrypt(forged, nonce: nonce4).should be_nil # 2,047th

        error = expect_raises(Beryl::Crypto::MessageTooLong) do
          counted.decrypt(Bytes.new(1025 + 4), nonce: nonce4)
        end
        error.message.should eq(expected_4)

        counted.authentic?(sealed_short, nonce: nonce4).should be_true # 2,048th
        error = expect_raises(Beryl::Crypto::InvocationLimitReached) do
          counted.decrypt(sealed_short, nonce: nonce4)
        end
        error.message.should eq(expected_limit_4)

        # 8-byte tag oversized packet and (2^32 + 1)th decryption.
        key8 = Bytes.new(32) { |index| (index + 0x50).to_u8 }
        nonce8 = Bytes.new(12) { |index| (index + 0x60).to_u8 }
        cipher8 = Beryl::Crypto::V1::AESGCM.new(key8, tag_bytesize: 8)
        expected_8 = "AES-GCM with an 8-byte tag takes at most 32768 bytes of message and associated data, not 32769"

        [{32_769, 0}, {0, 32_769}, {20_000, 12_769}].each do |plaintext_size, aad_size|
          aad = Bytes.new(aad_size, 0x54_u8)
          fake_sealed = Bytes.new(plaintext_size + 8, 0x55_u8)

          error = expect_raises(Beryl::Crypto::MessageTooLong) do
            cipher8.decrypt(fake_sealed, nonce: nonce8, associated_data: aad)
          end
          error.message.should eq(expected_8)

          marker8 = Bytes.new(plaintext_size, 0xA5_u8)
          error = expect_raises(Beryl::Crypto::MessageTooLong) do
            cipher8.decrypt(fake_sealed, into: marker8, nonce: nonce8, associated_data: aad)
          end
          error.message.should eq(expected_8)
          marker8.all?(&.zero?).should be_true
        end

        sealed_64 = cipher8.encrypt("64-bit tag", nonce: nonce8)
        cipher8.short_tag_decryption_count_for_spec = (1_u64 << 32) - 1_u64
        cipher8.decrypt(sealed_64, nonce: nonce8).should eq("64-bit tag".to_slice)

        expected_limit_8 = "AES-GCM with an 8-byte tag allows at most 4294967296 decryptions under one key (SP 800-38D Appendix C)"
        error = expect_raises(Beryl::Crypto::InvocationLimitReached) do
          cipher8.decrypt(sealed_64, nonce: nonce8)
        end
        error.message.should eq(expected_limit_8)

        limit_marker_8 = Bytes.new(10, 0xA5_u8)
        error = expect_raises(Beryl::Crypto::InvocationLimitReached) do
          cipher8.decrypt(sealed_64, into: limit_marker_8, nonce: nonce8)
        end
        error.message.should eq(expected_limit_8)
        limit_marker_8.all?(&.zero?).should be_true
      end
    end
  end

  describe "#authentic?" do
    it "verifies short-tag ciphertexts within Appendix C limits" do
      key = Bytes.new(16) { |index| (index + 0x20).to_u8 }
      nonce = Bytes.new(12) { |index| (index + 0x30).to_u8 }
      cipher = Beryl::Crypto::V1::AESGCM.new(key, tag_bytesize: 4)
      sealed = cipher.encrypt("ok", nonce: nonce)
      cipher.authentic?(sealed, nonce: nonce).should be_true
    end

    context "at the boundary: exact Appendix C packet cap and final allowed decryption" do
      it "accepts 1,024-byte (4-byte tag) and 32,768-byte (8-byte tag) packets and the final allowed invocation" do
        key4 = Bytes.new(16) { |index| (index + 0x20).to_u8 }
        nonce4 = Bytes.new(12) { |index| (index + 0x30).to_u8 }
        cipher4 = Beryl::Crypto::V1::AESGCM.new(key4, tag_bytesize: 4)
        sealed4 = cipher4.encrypt(Bytes.new(1024, 0x41_u8), nonce: nonce4)
        cipher4.short_tag_decryption_count_for_spec = 2047_u64
        cipher4.authentic?(sealed4, nonce: nonce4).should be_true

        key8 = Bytes.new(32) { |index| (index + 0x50).to_u8 }
        nonce8 = Bytes.new(12) { |index| (index + 0x60).to_u8 }
        cipher8 = Beryl::Crypto::V1::AESGCM.new(key8, tag_bytesize: 8)
        sealed8 = cipher8.encrypt(Bytes.new(32_768, 0x51_u8), nonce: nonce8)
        cipher8.short_tag_decryption_count_for_spec = (1_u64 << 32) - 1_u64
        cipher8.authentic?(sealed8, nonce: nonce8).should be_true
      end
    end

    context "just past the boundary: oversized short-tag packets and exhausted decryption budget" do
      it "refuses 1,025 / 32,769-byte packets and invocations past 2^11 / 2^32 with exact error messages" do
        key4 = Bytes.new(16) { |index| (index + 0x20).to_u8 }
        nonce4 = Bytes.new(12) { |index| (index + 0x30).to_u8 }
        cipher4 = Beryl::Crypto::V1::AESGCM.new(key4, tag_bytesize: 4)
        expected_4 = "AES-GCM with a 4-byte tag takes at most 1024 bytes of message and associated data, not 1025"

        [{1025, 0}, {0, 1025}, {600, 425}].each do |plaintext_size, aad_size|
          aad = Bytes.new(aad_size, 0x44_u8)
          fake_sealed = Bytes.new(plaintext_size + 4, 0x45_u8)
          error = expect_raises(Beryl::Crypto::MessageTooLong) do
            cipher4.authentic?(fake_sealed, nonce: nonce4, associated_data: aad)
          end
          error.message.should eq(expected_4)
        end

        sealed_short = cipher4.encrypt("ok", nonce: nonce4)
        cipher4.short_tag_decryption_count_for_spec = 2048_u64
        error = expect_raises(Beryl::Crypto::InvocationLimitReached) do
          cipher4.authentic?(sealed_short, nonce: nonce4)
        end
        error.message.should eq("AES-GCM with a 4-byte tag allows at most 2048 decryptions under one key (SP 800-38D Appendix C)")

        key8 = Bytes.new(32) { |index| (index + 0x50).to_u8 }
        nonce8 = Bytes.new(12) { |index| (index + 0x60).to_u8 }
        cipher8 = Beryl::Crypto::V1::AESGCM.new(key8, tag_bytesize: 8)
        expected_8 = "AES-GCM with an 8-byte tag takes at most 32768 bytes of message and associated data, not 32769"

        [{32_769, 0}, {0, 32_769}, {20_000, 12_769}].each do |plaintext_size, aad_size|
          aad = Bytes.new(aad_size, 0x54_u8)
          fake_sealed = Bytes.new(plaintext_size + 8, 0x55_u8)
          error = expect_raises(Beryl::Crypto::MessageTooLong) do
            cipher8.authentic?(fake_sealed, nonce: nonce8, associated_data: aad)
          end
          error.message.should eq(expected_8)
        end

        sealed_64 = cipher8.encrypt("64-bit tag", nonce: nonce8)
        cipher8.short_tag_decryption_count_for_spec = 1_u64 << 32
        error = expect_raises(Beryl::Crypto::InvocationLimitReached) do
          cipher8.authentic?(sealed_64, nonce: nonce8)
        end
        error.message.should eq("AES-GCM with an 8-byte tag allows at most 4294967296 decryptions under one key (SP 800-38D Appendix C)")

        # Overflow-safe pre-allocation rejection on authentic? for both short
        # tag sizes with nonempty AAD exceeding Int32::MAX combined.
        huge_sealed = Slice.new(Pointer(UInt8).null, Int32::MAX)
        aad_100 = Bytes.new(100, 0x11_u8)
        error = expect_raises(Beryl::Crypto::MessageTooLong) do
          cipher4.authentic?(huge_sealed, nonce: nonce4, associated_data: aad_100)
        end
        error.message.should eq("AES-GCM with a 4-byte tag takes at most 1024 bytes of message and associated data, not #{Int32::MAX.to_i64 - 4 + 100}")

        error = expect_raises(Beryl::Crypto::MessageTooLong) do
          cipher8.authentic?(huge_sealed, nonce: nonce8, associated_data: aad_100)
        end
        error.message.should eq("AES-GCM with an 8-byte tag takes at most 32768 bytes of message and associated data, not #{Int32::MAX.to_i64 - 8 + 100}")
      end
    end
  end
end
