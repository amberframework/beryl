#!/usr/bin/ruby
# frozen_string_literal: true

# Picks the -D flags that make a replay runner select the code the first
# runner ran, from the two runners' lines of spec/probes/processor_dispatch.cr.
#
#   /usr/bin/ruby scripts/constant_time_replay_flags.rb "FIRST_RUNNER_LINE" "THIS_RUNNER_LINE"
#
# Beryl picks its x86-64 code from the processor at run time, and GitHub's
# runners differ: the AMD EPYC 7763 has no AVX-512, every other model has
# it. A check that failed on 256-bit code must be replayed on 256-bit code,
# so each feature the first runner lacked and this one has is turned off
# here. Prints the flags, space-separated (possibly none). The caller builds
# the dispatch probe again with them and compares the whole line with the
# first runner's: a feature no flag can turn on or off (one the first runner
# had and this one lacks, or AMD's split 512-bit operations) leaves the
# lines different, and the replay is then refused rather than run on other
# code.

LIST_OF_FLAGS_BY_FEATURE = {
  "HAS_AVX2"                                => "-Dberyl_without_avx2",
  "HAS_AVX512"                              => "-Dberyl_without_avx512",
  "HAS_WIDE_MULTIPLY_WITH_TWO_CARRY_CHAINS" => "-Dberyl_without_mulx",
}.freeze

def parse(line)
  line.split.to_h do |pair|
    name, value = pair.split("=", 2)
    abort "not a NAME=value pair: #{pair.inspect}" unless name && %w[true false].include?(value)
    [name, value == "true"]
  end
end

first_line, this_line = ARGV
abort "usage: constant_time_replay_flags.rb FIRST_RUNNER_LINE THIS_RUNNER_LINE" unless first_line && this_line

first_runner = parse(first_line)
this_runner = parse(this_line)
abort "the two lines name different features" unless first_runner.keys.sort == this_runner.keys.sort

list_of_flags = LIST_OF_FLAGS_BY_FEATURE.map do |feature, flag|
  flag if this_runner.fetch(feature) && !first_runner.fetch(feature)
end
puts list_of_flags.compact.join(" ")
