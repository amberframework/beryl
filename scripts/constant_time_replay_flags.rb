#!/usr/bin/ruby
# frozen_string_literal: true

# Makes a replay runner select the code the first runner ran, from the two
# runners' lines of spec/probes/processor_dispatch.cr.
#
#   /usr/bin/ruby scripts/constant_time_replay_flags.rb flags FIRST_RUNNER_LINE THIS_RUNNER_LINE
#   /usr/bin/ruby scripts/constant_time_replay_flags.rb matches FIRST_RUNNER_LINE REPLAY_LINE [IGNORED_FEATURE...]
#
# Beryl picks its x86-64 code from the processor at run time, and GitHub's
# runners differ: the AMD EPYC 7763 has no AVX-512, every other model has
# it. A check that failed on 256-bit code must be replayed on 256-bit code.
#
# `flags` prints the -D flags (space-separated, possibly none) that turn off
# each feature the first runner lacked and this one has.
#
# `matches` compares the first runner's line with the line of the dispatch
# probe built with those flags, and exits 0 when they agree on every feature
# but the IGNORED_FEATUREs, 1 otherwise. A feature no flag can turn on or off
# (one the first runner had and this one lacks) leaves them different, and
# the replay is then refused rather than run on other code. The caller
# ignores only features that select no code in the binary it replays.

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

mode, first_line, other_line, *list_of_ignored_features = ARGV
unless %w[flags matches].include?(mode) && first_line && other_line
  abort "usage: constant_time_replay_flags.rb flags FIRST THIS | matches FIRST REPLAY [IGNORED_FEATURE...]"
end

first_runner = parse(first_line)
other_runner = parse(other_line)
abort "the two lines name different features" unless first_runner.keys.sort == other_runner.keys.sort
list_of_unknown_features = list_of_ignored_features - first_runner.keys
abort "no such feature: #{list_of_unknown_features.join(", ")}" unless list_of_unknown_features.empty?

if mode == "flags"
  list_of_flags = LIST_OF_FLAGS_BY_FEATURE.map do |feature, flag|
    flag if other_runner.fetch(feature) && !first_runner.fetch(feature)
  end
  puts list_of_flags.compact.join(" ")
else
  list_of_differences = (first_runner.keys - list_of_ignored_features).reject do |feature|
    first_runner.fetch(feature) == other_runner.fetch(feature)
  end
  if list_of_differences.empty?
    puts "the replay selects the first runner's code"
  else
    puts "the replay would select other code: #{list_of_differences.join(", ")} differ"
    exit 1
  end
end
