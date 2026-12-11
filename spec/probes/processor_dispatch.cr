# Prints the processor features Beryl's code selection reads, as one line of
# NAME=value pairs. Built with the same -D flags as a timing binary, it
# tells which code that binary runs on this processor.
#
#     crystal-alpha build spec/probes/processor_dispatch.cr -o processor_dispatch && ./processor_dispatch
#
# CI's "Constant-time checks" job compares this line from the runner that
# failed a check with its own, so a replay runs the code that failed
# (scripts/constant_time_replay_flags.rb).
require "../../src/beryl/crypto/processor_features"

module ProcessorDispatch
  def self.signature : String
    {% begin %}
      [
        {% for name in %w[HAS_AES_INSTRUCTIONS HAS_AVX2 HAS_AVX512 HAS_AVX512_INTEGER_FUSED_MULTIPLY_ADD
                         HAS_BIT_MANIPULATION_INSTRUCTIONS HAS_CARRYLESS_MULTIPLY_INSTRUCTIONS HAS_DATA_INDEPENDENT_TIMING
                         HAS_GALOIS_COUNTER_MODE_INSTRUCTIONS HAS_SHA1_INSTRUCTIONS HAS_SHA256_INSTRUCTIONS
                         HAS_SHA512_INSTRUCTIONS HAS_THREE_WAY_EXCLUSIVE_OR HAS_VECTOR_AES HAS_VECTOR_CARRYLESS_MULTIPLY
                         HAS_VECTOR_INSTRUCTIONS HAS_WIDE_MULTIPLICATION HAS_WIDE_MULTIPLY_WITH_TWO_CARRY_CHAINS
                         SPLITS_512_BIT_OPERATIONS] %}
          "{{ name.id }}=#{Beryl::Crypto::ProcessorFeatures::{{ name.id }}}",
        {% end %}
      ].join(" ")
    {% end %}
  end
end

STDOUT.puts ProcessorDispatch.signature
