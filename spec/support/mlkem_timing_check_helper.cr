# Spec-only helper for the fixed-m′ ML-KEM timing check.
# Reopens the concrete decapsulation keys only in tests so the production
# API never exposes the intermediate K-PKE.Decrypt output, and wipes its
# temporary buffer before returning.
{% for kem in [Beryl::Crypto::V1::MLKEM768, Beryl::Crypto::V1::MLKEM1024] %}
  class {{ kem }}::DecapsulationKey
    def decrypts_to_expected_message_for_timing_check?(ciphertext : Bytes, expected_message : Bytes) : Bool
      refuse_if_wiped
      unless ciphertext.size == CIPHERTEXT_SIZE
        raise Beryl::Crypto::CiphertextSizeMismatch.new("an #{PARAMETER_SET_NAME} ciphertext is #{CIPHERTEXT_SIZE} bytes, not #{ciphertext.size}")
      end
      recovered = Bytes.new(SEED_SIZE)
      begin
        Beryl::Crypto::DataIndependentTiming.run { decrypt(recovered, ciphertext) }
        recovered == expected_message
      ensure
        Beryl::Crypto::SecretWiping.wipe(recovered)
      end
    end
  end
{% end %}
