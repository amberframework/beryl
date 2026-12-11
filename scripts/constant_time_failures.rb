#!/usr/bin/ruby
# frozen_string_literal: true

# Reads the log of a constant-time timing run and writes, for GitHub
# Actions' step outputs, what a fresh runner needs to replay its failures.
#
#   /usr/bin/ruby scripts/constant_time_failures.rb timing.log EXIT_STATUS >> "$GITHUB_OUTPUT"
#
# Writes three lines:
#   seed=0x…               the seed every check drew its inputs from
#                          (spec/support/timing_check_replay.cr)
#   failed_locations=…     the file:line of each failed example, space-separated
#   failed_count=N
#
# A shared runner can disturb a whole host's timings: on GitHub's AMD EPYC
# 7763 (Zen 3) runners, fixed inputs time apart from random ones even in
# code with no data-dependent path (docs/crypto/public-key.md, "Timing on
# x86-64"). So CI decides a failed timing check on a fresh runner: the
# "Constant-time checks" job replays each failed example there with the
# same seed, keys and inputs, built to select the code the first runner ran
# (scripts/constant_time_replay_flags.rb), at four times the measurements,
# and fails when any of them fails again.
#
# Exits 1 when the run failed but no failed example can be read from the log
# (a crash, a build error, a failure outside the examples), and when the log
# carries no seed: neither can be replayed, so the job fails at once.

log_path, exit_status_text = ARGV
abort "usage: constant_time_failures.rb LOG EXIT_STATUS" unless log_path && exit_status_text

log = File.read(log_path).gsub(/\e\[[0-9;]*m/, "")
exit_status = Integer(exit_status_text)

seed = log[/\bseed (0x[0-9a-f]{16})\b/, 1]
failed_locations = log.scan(/^crystal spec (\S+:\d+) #/).flatten.uniq

if seed.nil?
  warn "no seed in #{log_path}: the timing run did not reach its first report"
  exit 1
end

if exit_status != 0 && failed_locations.empty?
  warn "the timing run exited with status #{exit_status} and named no failed example"
  exit 1
end

puts "seed=#{seed}"
puts "failed_locations=#{failed_locations.join(" ")}"
puts "failed_count=#{failed_locations.size}"
