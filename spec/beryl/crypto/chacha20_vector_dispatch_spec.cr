require "../../spec_helper"

private def seal_portable_chacha20_poly1305(key : Bytes, nonce : Bytes, associated_data : Bytes, plaintext : Bytes) : Bytes
  sealed = Bytes.new(plaintext.size + 16)
  Beryl::Crypto::V1::ChaCha20StreamCipher.xor_keystream(key, nonce, 1_u32, plaintext, sealed[0, plaintext.size])
  one_time_key = Bytes.new(32)
  Beryl::Crypto::V1::ChaCha20StreamCipher.xor_keystream(key, nonce, 0_u32, one_time_key, one_time_key)
  Beryl::Crypto::V1::Poly1305OneTimeAuthenticator.authenticate_encrypted_message(
    one_time_key, associated_data, sealed[0, plaintext.size], sealed[plaintext.size, 16]
  )
  sealed
end

describe Beryl::Crypto::ProcessorFeatures do
  describe ".has_x86_64_vector_instructions?" do
    it "returns true for a typical x86-64 CPUID leaf 1 ECX carrying SSSE3 and SSE4.1" do
      typical_ecx = (1_u32 << 9) | (1_u32 << 19) | (1_u32 << 25)
      Beryl::Crypto::ProcessorFeatures.has_x86_64_vector_instructions?(typical_ecx).should be_true
    end

    context "at the boundary: SSSE3 (bit 9) and SSE4.1 (bit 19) both set" do
      it "returns true for the exact required bits and for all bits set" do
        ssse3_bit = 1_u32 << 9
        sse4_1_bit = 1_u32 << 19
        both_bits = ssse3_bit | sse4_1_bit

        Beryl::Crypto::ProcessorFeatures.has_x86_64_vector_instructions?(both_bits).should be_true
        Beryl::Crypto::ProcessorFeatures.has_x86_64_vector_instructions?(0xffff_ffff_u32).should be_true
      end
    end

    context "just past the boundary: missing SSSE3, missing SSE4.1, or only adjacent bits" do
      it "returns false when either required bit is missing" do
        ssse3_bit = 1_u32 << 9
        sse4_1_bit = 1_u32 << 19

        Beryl::Crypto::ProcessorFeatures.has_x86_64_vector_instructions?(0_u32).should be_false
        Beryl::Crypto::ProcessorFeatures.has_x86_64_vector_instructions?(ssse3_bit).should be_false
        Beryl::Crypto::ProcessorFeatures.has_x86_64_vector_instructions?(sse4_1_bit).should be_false
        Beryl::Crypto::ProcessorFeatures.has_x86_64_vector_instructions?(0xffff_ffff_u32 ^ ssse3_bit).should be_false
        Beryl::Crypto::ProcessorFeatures.has_x86_64_vector_instructions?(0xffff_ffff_u32 ^ sse4_1_bit).should be_false

        adjacent_bits = (1_u32 << 8) | (1_u32 << 10) | (1_u32 << 18) | (1_u32 << 20)
        Beryl::Crypto::ProcessorFeatures.has_x86_64_vector_instructions?(adjacent_bits).should be_false
      end
    end
  end
end

describe "ChaCha20 vector dispatch and portable fallback (#54)" do
  {% if flag?(:beryl_portable_ciphers) %}
    it "disables HAS_VECTOR_INSTRUCTIONS under -Dberyl_portable_ciphers" do
      Beryl::Crypto::ProcessorFeatures::HAS_VECTOR_INSTRUCTIONS.should be_false
    end
  {% end %}

  it "matches the portable ChaCha20 and ChaCha20-Poly1305 paths to the vector path on the RFC 8439 §2.3.2, §2.4.2, §2.8.2, Appendix A.1, Appendix A.2, and Appendix A.5 vectors" do
    rfc_text = VectorFile.read("rfc/rfc8439.txt")

    # Section 2.3.2: ChaCha20 block function test vector
    s232_lines = RfcHexDump.section(rfc_text, /\A2\.3\.2\.  Test Vector for the ChaCha20 Block Function/, /\A2\.4\.  /)
    s232_key = Bytes.new(32, &.to_u8)
    s232_nonce = "000000090000004a00000000".hexbytes
    s232_expected = RfcHexDump.values_after(s232_lines, /\A\s+Serialized Block:/).first
    s232_expected.size.should eq(64)

    portable_s232 = Bytes.new(64)
    Beryl::Crypto::V1::ChaCha20StreamCipher.xor_keystream(s232_key, s232_nonce, 1_u32, Bytes.new(64), portable_s232)
    portable_s232.should eq(s232_expected)

    if Beryl::Crypto::ProcessorFeatures::HAS_VECTOR_INSTRUCTIONS
      vector_s232 = Bytes.new(64)
      Beryl::Crypto::V1::ChaCha20WithVectorInstructions.xor_keystream(s232_key, s232_nonce, 1_u32, Bytes.new(64), vector_s232)
      vector_s232.should eq(portable_s232)
    end

    # Section 2.4.2: ChaCha20 encryption test vector ("Sunscreen")
    s242_lines = RfcHexDump.section(rfc_text, /\A2\.4\.2\.  Example and Test Vector for the ChaCha20 Cipher/, /\A2\.5\.  /)
    s242_key = Bytes.new(32, &.to_u8)
    s242_nonce = "000000000000004a00000000".hexbytes
    s242_plaintext = RfcHexDump.values_after(s242_lines, /\A\s+Plaintext Sunscreen:/).first
    s242_expected = RfcHexDump.values_after(s242_lines, /\A\s+Ciphertext Sunscreen:/).first
    s242_plaintext.size.should eq(114)
    s242_expected.size.should eq(114)

    portable_s242 = Bytes.new(s242_plaintext.size)
    Beryl::Crypto::V1::ChaCha20StreamCipher.xor_keystream(s242_key, s242_nonce, 1_u32, s242_plaintext, portable_s242)
    portable_s242.should eq(s242_expected)

    if Beryl::Crypto::ProcessorFeatures::HAS_VECTOR_INSTRUCTIONS
      vector_s242 = Bytes.new(s242_plaintext.size)
      Beryl::Crypto::V1::ChaCha20WithVectorInstructions.xor_keystream(s242_key, s242_nonce, 1_u32, s242_plaintext, vector_s242)
      vector_s242.should eq(portable_s242)
    end

    # Appendix A.1: five keystream blocks
    a1_lines = RfcHexDump.section(rfc_text, /\AA\.1\.  The ChaCha20 Block Functions/, /\AA\.2\.  /)
    a1_keys = RfcHexDump.values_after(a1_lines, /\A\s+Key:/)
    a1_nonces = RfcHexDump.values_after(a1_lines, /\A\s+Nonce:/)
    a1_keystreams = RfcHexDump.values_after(a1_lines, /\A\s+Keystream:/)
    a1_counters = a1_lines.compact_map { |line| line.match(/\A\s+Block Counter = (\d+)/).try(&.[1].to_u32) }
    a1_keystreams.size.should eq(5)

    a1_keys.each_with_index do |key, index|
      portable = Bytes.new(64)
      Beryl::Crypto::V1::ChaCha20StreamCipher.xor_keystream(key, a1_nonces[index], a1_counters[index], Bytes.new(64), portable)
      portable.should eq(a1_keystreams[index])

      if Beryl::Crypto::ProcessorFeatures::HAS_VECTOR_INSTRUCTIONS
        vector = Bytes.new(64)
        Beryl::Crypto::V1::ChaCha20WithVectorInstructions.xor_keystream(key, a1_nonces[index], a1_counters[index], Bytes.new(64), vector)
        vector.should eq(portable)
      end
    end

    # Appendix A.2: three encryption messages
    a2_lines = RfcHexDump.section(rfc_text, /\AA\.2\.  ChaCha20 Encryption/, /\AA\.3\.  /)
    a2_keys = RfcHexDump.values_after(a2_lines, /\A\s+Key:/)
    a2_nonces = RfcHexDump.values_after(a2_lines, /\A\s+Nonce:/)
    a2_plaintexts = RfcHexDump.values_after(a2_lines, /\A\s+Plaintext:/)
    a2_ciphertexts = RfcHexDump.values_after(a2_lines, /\A\s+Ciphertext:/)
    a2_counters = a2_lines.compact_map { |line| line.match(/Initial Block Counter = (\d+)/).try(&.[1].to_u32) }
    a2_keys.size.should eq(3)

    a2_keys.each_with_index do |key, index|
      plaintext = a2_plaintexts[index]
      portable = Bytes.new(plaintext.size)
      Beryl::Crypto::V1::ChaCha20StreamCipher.xor_keystream(key, a2_nonces[index], a2_counters[index], plaintext, portable)
      portable.should eq(a2_ciphertexts[index])

      if Beryl::Crypto::ProcessorFeatures::HAS_VECTOR_INSTRUCTIONS
        vector = Bytes.new(plaintext.size)
        Beryl::Crypto::V1::ChaCha20WithVectorInstructions.xor_keystream(key, a2_nonces[index], a2_counters[index], plaintext, vector)
        vector.should eq(portable)
      end
    end

    # Section 2.8.2: AEAD_CHACHA20_POLY1305 encryption and decryption
    s282_lines = RfcHexDump.section(rfc_text, /\A2\.8\.2\.  Example and Test Vector for AEAD_CHACHA20_POLY1305/, /\A3\.  /)
    s282_plaintext = RfcHexDump.values_after(s282_lines, /\A\s+Plaintext:/).first
    s282_aad = RfcHexDump.values_after(s282_lines, /\A\s+AAD:/).first
    s282_key = RfcHexDump.values_after(s282_lines, /\A\s+Key:/).first
    s282_ciphertext = RfcHexDump.values_after(s282_lines, /\A\s+Ciphertext:/).first
    s282_tag = RfcHexDump.values_after(s282_lines, /\A\s+Tag:/).first
    s282_nonce = "070000004041424344454647".hexbytes

    expected_s282 = Bytes.new(s282_ciphertext.size + s282_tag.size)
    s282_ciphertext.copy_to(expected_s282)
    s282_tag.copy_to(expected_s282[s282_ciphertext.size, s282_tag.size])

    portable_s282 = seal_portable_chacha20_poly1305(s282_key, s282_nonce, s282_aad, s282_plaintext)
    portable_s282.should eq(expected_s282)

    cipher_s282 = Beryl::Crypto::V1::ChaCha20Poly1305.new(s282_key)
    cipher_s282.encrypt(s282_plaintext, nonce: s282_nonce, associated_data: s282_aad).should eq(portable_s282)
    cipher_s282.decrypt(portable_s282, nonce: s282_nonce, associated_data: s282_aad).should eq(s282_plaintext)

    if Beryl::Crypto::ProcessorFeatures::HAS_VECTOR_INSTRUCTIONS
      vector_s282 = Bytes.new(s282_plaintext.size + 16)
      Beryl::Crypto::V1::ChaCha20WithVectorInstructions.seal(
        s282_key, s282_nonce, s282_aad, s282_plaintext,
        vector_s282[0, s282_plaintext.size], vector_s282[s282_plaintext.size, 16]
      )
      vector_s282.should eq(portable_s282)

      opened_s282 = Bytes.new(s282_plaintext.size)
      Beryl::Crypto::V1::ChaCha20WithVectorInstructions.open(
        s282_key, s282_nonce, s282_aad,
        vector_s282[0, s282_plaintext.size], vector_s282[s282_plaintext.size, 16], opened_s282
      ).should be_true
      opened_s282.should eq(s282_plaintext)
    end

    # Appendix A.5: 265-byte AEAD message (crosses the 192-byte x86-64 SSE group width)
    a5_lines = RfcHexDump.section(rfc_text, /\AA\.5\.  ChaCha20-Poly1305 AEAD Decryption/, /\AAppendix B\.  /)
    a5_key = RfcHexDump.values_after(a5_lines, /\A\s+The ChaCha20 Key\s*\z/).first
    a5_ciphertext = RfcHexDump.values_after(a5_lines, /\A\s+Ciphertext:/).first
    a5_nonce = RfcHexDump.values_after(a5_lines, /\A\s+The nonce:/).first
    a5_aad = RfcHexDump.values_after(a5_lines, /\A\s+The AAD:/).first
    a5_tag = RfcHexDump.values_after(a5_lines, /\A\s+Received Tag:/).first

    expected_a5 = Bytes.new(a5_ciphertext.size + a5_tag.size)
    a5_ciphertext.copy_to(expected_a5)
    a5_tag.copy_to(expected_a5[a5_ciphertext.size, a5_tag.size])

    a5_plaintext = Bytes.new(a5_ciphertext.size)
    Beryl::Crypto::V1::ChaCha20StreamCipher.xor_keystream(a5_key, a5_nonce, 1_u32, a5_ciphertext, a5_plaintext)
    portable_a5 = seal_portable_chacha20_poly1305(a5_key, a5_nonce, a5_aad, a5_plaintext)
    portable_a5.should eq(expected_a5)

    cipher_a5 = Beryl::Crypto::V1::ChaCha20Poly1305.new(a5_key)
    cipher_a5.encrypt(a5_plaintext, nonce: a5_nonce, associated_data: a5_aad).should eq(portable_a5)
    cipher_a5.decrypt(expected_a5, nonce: a5_nonce, associated_data: a5_aad).should eq(a5_plaintext)

    if Beryl::Crypto::ProcessorFeatures::HAS_VECTOR_INSTRUCTIONS
      vector_a5 = Bytes.new(a5_plaintext.size + 16)
      Beryl::Crypto::V1::ChaCha20WithVectorInstructions.seal(
        a5_key, a5_nonce, a5_aad, a5_plaintext,
        vector_a5[0, a5_plaintext.size], vector_a5[a5_plaintext.size, 16]
      )
      vector_a5.should eq(portable_a5)
    end
  end
end
