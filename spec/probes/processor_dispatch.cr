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
        # Every feature constant ProcessorFeatures declares, so one added
        # there is compared here too.
        {% for name in Beryl::Crypto::ProcessorFeatures.constants.select { |constant| constant.stringify.starts_with?("HAS_") || constant.stringify.starts_with?("SPLITS_") }.sort_by(&.stringify) %}
          "{{ name.id }}=#{Beryl::Crypto::ProcessorFeatures::{{ name.id }}}",
        {% end %}
      ].join(" ")
    {% end %}
  end
end

STDOUT.puts ProcessorDispatch.signature
