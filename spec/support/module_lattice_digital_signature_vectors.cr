require "../../src/beryl/crypto"

# The internal functions of ML-DSA (FIPS 204 Algorithms 7 and 8, and signing
# with chosen randomness) are private in the library, as FIPS 204 §6 asks.
# The published test vectors are written against them, so the specs reach
# them through the methods below, which exist only in the spec build.
{% for parameter_set in [44, 65, 87] %}
  module Beryl::Crypto::V1::ModuleLatticeDigitalSignature{{ parameter_set }}
    class SigningKey
      def sign_with_randomness_for_vectors(message : Bytes | String, context : Bytes, randomness : Bytes) : Bytes
        sign_with_randomness(message, context, randomness)
      end

      def sign_formatted_message_for_vectors(formatted_message : Bytes, randomness : Bytes) : Bytes
        sign_formatted(randomness, formatted_message)
      end

      def sign_message_representative_for_vectors(mu : Bytes, randomness : Bytes) : Bytes
        sign_message_representative(mu, randomness)
      end
    end

    class VerificationKey
      def verify_formatted_message_for_vectors(formatted_message : Bytes, signature : Bytes) : Bool
        verify_formatted(signature, formatted_message)
      end

      def verify_message_representative_for_vectors(mu : Bytes, signature : Bytes) : Bool
        verify_message_representative(mu, signature)
      end
    end
  end
{% end %}
