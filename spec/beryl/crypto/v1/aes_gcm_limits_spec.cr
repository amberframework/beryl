require "../../../spec_helper"

describe "Beryl::Crypto::V1::AESGCM limits (NIST SP 800-38D)" do
  it "accepts tag sizes 4, 8, 12, 13, 14, 15 and 16 bytes and refuses every step outside with TagSizeNotSupported" do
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

    {-1, 0, 3, 5, 7, 9, 11, 17}.each do |bad_tag_bytesize|
      expect_raises(
        Beryl::Crypto::TagSizeNotSupported,
        "a GCM tag is 16, 15, 14, 13, 12, 8, 4 bytes, not #{bad_tag_bytesize}"
      ) do
        Beryl::Crypto::V1::AESGCM.new(key, tag_bytesize: bad_tag_bytesize)
      end
    end
  end

  it "enforces SP 800-38D Appendix C Table 1 (1,024 bytes combined, 2^11 decryptions) for 4-byte tags" do
    key = Bytes.new(16) { |index| (index + 0x20).to_u8 }
    nonce = Bytes.new(12) { |index| (index + 0x30).to_u8 }
    cipher = Beryl::Crypto::V1::AESGCM.new(key, tag_bytesize: 4)

    # Smallest valid combined length (0 bytes) and largest valid (1,024 bytes)
    # across all plaintext/AAD splits.
    [{0, 0}, {1024, 0}, {0, 1024}, {600, 424}].each do |plaintext_size, aad_size|
      plaintext = Bytes.new(plaintext_size, 0x41_u8)
      aad = Bytes.new(aad_size, 0x42_u8)
      sealed = cipher.encrypt(plaintext, nonce: nonce, associated_data: aad)
      cipher.decrypt(sealed, nonce: nonce, associated_data: aad).should eq(plaintext)
      cipher.authentic?(sealed, nonce: nonce, associated_data: aad).should be_true
    end

    # One step above (1,025 bytes combined) raises MessageTooLong on encrypt,
    # decrypt and authentic?.
    expected_length_error = "AES-GCM with a 4-byte tag takes at most 1024 bytes of message and associated data, not 1025"
    [{1025, 0}, {0, 1025}, {600, 425}].each do |plaintext_size, aad_size|
      plaintext = Bytes.new(plaintext_size, 0x43_u8)
      aad = Bytes.new(aad_size, 0x44_u8)
      fake_sealed = Bytes.new(plaintext_size + 4, 0x45_u8)

      expect_raises(Beryl::Crypto::MessageTooLong, expected_length_error) do
        cipher.encrypt(plaintext, nonce: nonce, associated_data: aad)
      end
      expect_raises(Beryl::Crypto::MessageTooLong, expected_length_error) do
        cipher.encrypt(plaintext, into: Bytes.new(plaintext_size + 4), nonce: nonce, associated_data: aad)
      end
      expect_raises(Beryl::Crypto::MessageTooLong, expected_length_error) do
        cipher.decrypt(fake_sealed, nonce: nonce, associated_data: aad)
      end
      expect_raises(Beryl::Crypto::MessageTooLong, expected_length_error) do
        cipher.decrypt(fake_sealed, into: Bytes.new(plaintext_size), nonce: nonce, associated_data: aad)
      end
      expect_raises(Beryl::Crypto::MessageTooLong, expected_length_error) do
        cipher.authentic?(fake_sealed, nonce: nonce, associated_data: aad)
      end
    end

    # Exact decryption invocation limit (2^11 = 2,048), exercised end-to-end
    # from 0 without any test seam.
    fresh = Beryl::Crypto::V1::AESGCM.new(key, tag_bytesize: 4)
    sealed_short = fresh.encrypt("ok", nonce: nonce)
    2048.times do
      fresh.decrypt(sealed_short, nonce: nonce).should eq("ok".to_slice)
    end
    expected_limit_error = "AES-GCM with a 4-byte tag allows at most 2048 decryptions under one key (SP 800-38D Appendix C)"
    expect_raises(Beryl::Crypto::InvocationLimitReached, expected_limit_error) do
      fresh.decrypt(sealed_short, nonce: nonce)
    end
    expect_raises(Beryl::Crypto::InvocationLimitReached, expected_limit_error) do
      fresh.decrypt(sealed_short, into: Bytes.new(2), nonce: nonce)
    end
    expect_raises(Beryl::Crypto::InvocationLimitReached, expected_limit_error) do
      fresh.authentic?(sealed_short, nonce: nonce)
    end

    # Forged tag attempts and authentic? consume the budget; oversized packets
    # rejected before GHASH do not.
    counted = Beryl::Crypto::V1::AESGCM.new(key, tag_bytesize: 4)
    counted.set_short_tag_decryption_count_for_testing(2046_u64)
    forged = sealed_short.dup
    forged[-1] ^= 0x01_u8
    counted.decrypt(forged, nonce: nonce).should be_nil # 2,047th

    expect_raises(Beryl::Crypto::MessageTooLong, expected_length_error) do
      counted.decrypt(Bytes.new(1025 + 4), nonce: nonce)
    end

    counted.authentic?(sealed_short, nonce: nonce).should be_true # 2,048th
    expect_raises(Beryl::Crypto::InvocationLimitReached, expected_limit_error) do
      counted.decrypt(sealed_short, nonce: nonce)
    end
  end

  it "enforces SP 800-38D Appendix C Table 2 (32,768 bytes combined, 2^32 decryptions) for 8-byte tags" do
    key = Bytes.new(32) { |index| (index + 0x50).to_u8 }
    nonce = Bytes.new(12) { |index| (index + 0x60).to_u8 }
    cipher = Beryl::Crypto::V1::AESGCM.new(key, tag_bytesize: 8)

    # Largest valid combined length (32,768 bytes) across splits.
    [{32_768, 0}, {0, 32_768}, {20_000, 12_768}].each do |plaintext_size, aad_size|
      plaintext = Bytes.new(plaintext_size, 0x51_u8)
      aad = Bytes.new(aad_size, 0x52_u8)
      sealed = cipher.encrypt(plaintext, nonce: nonce, associated_data: aad)
      cipher.decrypt(sealed, nonce: nonce, associated_data: aad).should eq(plaintext)
      cipher.authentic?(sealed, nonce: nonce, associated_data: aad).should be_true
    end

    # One step above (32,769 bytes combined) raises MessageTooLong.
    expected_length_error = "AES-GCM with an 8-byte tag takes at most 32768 bytes of message and associated data, not 32769"
    [{32_769, 0}, {0, 32_769}, {20_000, 12_769}].each do |plaintext_size, aad_size|
      plaintext = Bytes.new(plaintext_size, 0x53_u8)
      aad = Bytes.new(aad_size, 0x54_u8)
      fake_sealed = Bytes.new(plaintext_size + 8, 0x55_u8)

      expect_raises(Beryl::Crypto::MessageTooLong, expected_length_error) do
        cipher.encrypt(plaintext, nonce: nonce, associated_data: aad)
      end
      expect_raises(Beryl::Crypto::MessageTooLong, expected_length_error) do
        cipher.decrypt(fake_sealed, nonce: nonce, associated_data: aad)
      end
      expect_raises(Beryl::Crypto::MessageTooLong, expected_length_error) do
        cipher.authentic?(fake_sealed, nonce: nonce, associated_data: aad)
      end
    end

    # Decryption invocation edge at 2^32 (4,294,967,296).
    sealed_short = cipher.encrypt("64-bit tag", nonce: nonce)
    cipher.set_short_tag_decryption_count_for_testing((1_u64 << 32) - 1_u64)
    cipher.decrypt(sealed_short, nonce: nonce).should eq("64-bit tag".to_slice)

    expected_limit_error = "AES-GCM with an 8-byte tag allows at most 4294967296 decryptions under one key (SP 800-38D Appendix C)"
    expect_raises(Beryl::Crypto::InvocationLimitReached, expected_limit_error) do
      cipher.decrypt(sealed_short, nonce: nonce)
    end
    expect_raises(Beryl::Crypto::InvocationLimitReached, expected_limit_error) do
      cipher.decrypt(sealed_short, into: Bytes.new(10), nonce: nonce)
    end
    expect_raises(Beryl::Crypto::InvocationLimitReached, expected_limit_error) do
      cipher.authentic?(sealed_short, nonce: nonce)
    end

    # Standard tag sizes (12 and 16 bytes) are not subject to Appendix C caps.
    {12, 16}.each do |standard_tag|
      standard_cipher = Beryl::Crypto::V1::AESGCM.new(key, tag_bytesize: standard_tag)
      large = Bytes.new(32_769, 0x56_u8)
      sealed = standard_cipher.encrypt(large, nonce: nonce)
      standard_cipher.decrypt(sealed, nonce: nonce).should eq(large)
    end
  end

  it "enforces SP 800-38D 8.3 (at most 2^32 encryptions with non-12-byte nonces under one key)" do
    key = Bytes.new(16) { |index| (index + 0x70).to_u8 }
    cipher = Beryl::Crypto::V1::AESGCM.new(key)
    nonce_11 = Bytes.new(11, 0x71_u8)
    nonce_13 = Bytes.new(13, 0x72_u8)
    nonce_1 = Bytes[0x73_u8]
    nonce_12 = Bytes.new(12, 0x74_u8)

    # Start two below 2^32 to prove allocating encrypt counts once per call
    # (not twice through encrypt(into:)).
    cipher.set_non_standard_nonce_encryption_count_for_testing((1_u64 << 32) - 2_u64)
    sealed_first = cipher.encrypt("first", nonce: nonce_11)   # 2^32 - 1
    sealed_second = cipher.encrypt("second", nonce: nonce_13) # 2^32

    expected_limit_error = "AES-GCM allows at most 4294967296 encryptions with non-12-byte nonces under one key (SP 800-38D §8.3)"
    {nonce_1, nonce_11, nonce_13}.each do |non_standard_nonce|
      expect_raises(Beryl::Crypto::InvocationLimitReached, expected_limit_error) do
        cipher.encrypt("over", nonce: non_standard_nonce)
      end
      expect_raises(Beryl::Crypto::InvocationLimitReached, expected_limit_error) do
        cipher.encrypt("over", into: Bytes.new(4 + 16), nonce: non_standard_nonce)
      end
    end

    # Decrypting messages encrypted with non-12-byte nonces still succeeds, and
    # standard 12-byte nonce encryptions are unaffected.
    cipher.decrypt(sealed_first, nonce: nonce_11).should eq("first".to_slice)
    cipher.decrypt(sealed_second, nonce: nonce_13).should eq("second".to_slice)
    sealed_12 = cipher.encrypt("standard", nonce: nonce_12)
    cipher.decrypt(sealed_12, nonce: nonce_12).should eq("standard".to_slice)
  end
end
