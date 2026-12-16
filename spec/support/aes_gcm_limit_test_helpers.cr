# Spec-only accessors to position AES-GCM invocation counters at SP 800-38D
# §8.3 and Appendix C boundaries without running 2^32 operations. Keeps
# mutable counter setters out of the production library API.
class Beryl::Crypto::V1::AdvancedEncryptionStandardInGaloisCounterMode
  private SPEC_NON_STANDARD_NONCE_SEEN_BIT = 1_u64 << 63
  private SPEC_ENCRYPTION_COUNT_MASK       = SPEC_NON_STANDARD_NONCE_SEEN_BIT - 1_u64

  def encryption_count_for_spec=(count : UInt64) : Nil
    @encryption_accounting.set(count & SPEC_ENCRYPTION_COUNT_MASK)
  end

  def non_standard_nonce_encryption_count_for_spec=(count : UInt64) : Nil
    @encryption_accounting.set(SPEC_NON_STANDARD_NONCE_SEEN_BIT | (count & SPEC_ENCRYPTION_COUNT_MASK))
  end

  def short_tag_decryption_count_for_spec=(count : UInt64) : Nil
    @short_tag_decryption_count.set(count)
  end
end
