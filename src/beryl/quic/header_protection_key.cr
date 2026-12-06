require "../crypto"
require "../tls/protocol"
require "../tls/key_schedule"

module Beryl::QUIC
  # :nodoc:
  #
  # The header protection key of one direction (RFC 9001 §5.4): it turns a
  # 16-byte sample of a packet's ciphertext into the 5-byte mask over the
  # packet's first byte and packet number. A key update keeps this key
  # (§6), so every generation of a `PacketProtection` shares one instance;
  # it is wiped when the last generation holding it is wiped.
  class HeaderProtectionKey
    SAMPLE_BYTESIZE = 16
    MASK_BYTESIZE   =  5

    @cipher_suite : TLS::CipherSuite
    # The ChaCha20 key; empty for an AES suite.
    @chacha20_key : Bytes
    @round_count : Int32
    # The AES round keys for the processor's instructions, or as the
    # portable code's words; whichever is unused is empty.
    @round_key_bytes : Bytes
    @round_keys : Slice(UInt64)
    @generation_count = 1

    def initialize(@cipher_suite : TLS::CipherSuite, traffic_secret : Bytes)
      key = TLS::KeySchedule.expand_label(@cipher_suite.hash_algorithm, traffic_secret, "quic hp", Bytes.empty, @cipher_suite.key_bytesize)
      @round_key_bytes = Bytes.empty
      @round_keys = Slice(UInt64).empty
      if @cipher_suite.tls_chacha20_poly1305_sha256?
        @chacha20_key = key
        @round_count = 0
        return
      end

      @chacha20_key = Bytes.empty
      @round_count = Crypto::V1::BitslicedAdvancedEncryptionStandard.round_count_for(key.size)
      if Crypto::ProcessorFeatures::HAS_GALOIS_COUNTER_MODE_INSTRUCTIONS
        @round_key_bytes = Bytes.new(Crypto::V1::BitslicedAdvancedEncryptionStandard::ROUND_KEY_BYTESIZE)
        Crypto::DataIndependentTiming.run { Crypto::V1::BitslicedAdvancedEncryptionStandard.write_round_key_bytes(key, @round_key_bytes) }
      else
        @round_keys = Slice(UInt64).new(Crypto::V1::BitslicedAdvancedEncryptionStandard::ROUND_KEY_WORD_COUNT, 0_u64)
        Crypto::DataIndependentTiming.run { Crypto::V1::BitslicedAdvancedEncryptionStandard.expand_key(key, @round_keys) }
      end
      Crypto::SecretWiping.wipe(key)
    end

    # Returns the 5-byte mask for *sample*: the first bytes of AES-ECB of
    # the sample (§5.4.3), or of ChaCha20 keyed with this key, its block
    # counter the sample's first four bytes (little-endian) and its nonce
    # the other twelve, over five zero bytes (§5.4.4).
    def mask(sample : Bytes) : Bytes
      mask = Bytes.new(MASK_BYTESIZE)
      mask(sample, into: mask)
      mask
    end

    # Writes the mask for *sample* into *mask* (5 bytes), allocating nothing.
    def mask(sample : Bytes, *, into mask : Bytes) : Nil
      raise Crypto::KeyWiped.new("the header protection key was wiped") if @generation_count == 0
      unless sample.size == SAMPLE_BYTESIZE
        raise ArgumentError.new("a header protection sample is #{SAMPLE_BYTESIZE} bytes, not #{sample.size}")
      end
      unless mask.size == MASK_BYTESIZE
        raise Crypto::OutputSizeMismatch.new("a header protection mask is #{MASK_BYTESIZE} bytes, the buffer holds #{mask.size}")
      end
      Crypto::DataIndependentTiming.run do
        if @cipher_suite.tls_chacha20_poly1305_sha256?
          mask.fill(0_u8)
          counter = IO::ByteFormat::LittleEndian.decode(UInt32, sample[0, 4])
          Crypto::V1::ChaCha20StreamCipher.xor_keystream(@chacha20_key, sample[4, 12], counter, mask, mask)
        else
          write_aes_mask(sample, mask)
        end
      end
    end

    # Notes one more `PacketProtection` generation holding this key.
    def share : HeaderProtectionKey
      raise Crypto::KeyWiped.new("the header protection key was wiped") if @generation_count == 0
      @generation_count += 1
      self
    end

    # Notes that one generation let go of this key, and wipes the key when
    # it was the last.
    def release : Nil
      return if @generation_count == 0
      @generation_count -= 1
      return unless @generation_count == 0
      Crypto::SecretWiping.wipe(@chacha20_key)
      Crypto::SecretWiping.wipe(@round_key_bytes)
      Crypto::SecretWiping.wipe(@round_keys)
    end

    # AES of one block is the first block of counter mode's keystream when
    # the counter block is that block, so the counter-mode code both
    # implementations already have encrypts the sample; XORed into zeros,
    # the keystream is the encryption itself.
    private def write_aes_mask(sample : Bytes, mask : Bytes) : Nil
      encrypted_storage = StaticArray(UInt8, 16).new(0_u8)
      encrypted = encrypted_storage.to_slice
      counter_storage = StaticArray(UInt8, 16).new(0_u8)
      counter_block = counter_storage.to_slice
      sample.copy_to(counter_block)
      if Crypto::ProcessorFeatures::HAS_GALOIS_COUNTER_MODE_INSTRUCTIONS
        Crypto::V1::GaloisCounterModeWithProcessorInstructions.xor_counter_keystream(@round_key_bytes, @round_count, counter_block, encrypted, encrypted)
      else
        Crypto::V1::BitslicedAdvancedEncryptionStandard.xor_counter_keystream(@round_keys, @round_count, counter_block, encrypted, encrypted)
      end
      encrypted[0, MASK_BYTESIZE].copy_to(mask)
      Crypto::SecretWiping.wipe(encrypted)
      Crypto::SecretWiping.wipe(counter_block)
    end
  end
end
