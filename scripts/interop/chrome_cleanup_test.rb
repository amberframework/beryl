#!/usr/bin/ruby
# frozen_string_literal: true

require_relative "chrome_cleanup"

def assert_equal(expected, actual, label)
  return if expected == actual

  raise "FAIL (#{label}): expected #{expected.inspect}, got #{actual.inspect}"
end

# 1. Immediate exit: no sleep, no SIGKILL, no survivors.
now = 100.0
sleeps = []
kills = []
polls = 0
result = InteropChromeCleanup.wait_for_exit_or_kill(
  "/tmp/beryl-chrome-immediate",
  clock: -> { now },
  sleeper: ->(duration) { sleeps << duration; now += duration },
  finder: ->(pattern) { polls += 1; assert_equal("--user-data-dir=/tmp/beryl-chrome-immediate", pattern, "immediate pattern"); "" },
  killer: ->(pattern) { kills << pattern; true }
)
assert_equal([], result, "immediate survivors")
assert_equal(1, polls, "immediate poll count")
assert_equal([], sleeps, "immediate sleeps")
assert_equal([], kills, "immediate kills")

# 2. Delayed exit before the 2.0 s deadline: polls until gone, no SIGKILL.
now = 200.0
sleeps = []
kills = []
polls = 0
result = InteropChromeCleanup.wait_for_exit_or_kill(
  "/tmp/beryl-chrome-delayed",
  clock: -> { now },
  sleeper: ->(duration) { sleeps << duration; now += duration },
  finder: ->(_pattern) { polls += 1; polls < 4 ? "4123\n4124\n" : "" },
  killer: ->(pattern) { kills << pattern; true }
)
assert_equal([], result, "delayed survivors")
assert_equal(4, polls, "delayed poll count")
assert_equal([0.05, 0.05, 0.05], sleeps, "delayed sleeps")
assert_equal([], kills, "delayed kills")

# 3. Exit on the exact deadline check (no extra sleep, no SIGKILL).
now = 300.0
sleeps = []
kills = []
polls = 0
result = InteropChromeCleanup.wait_for_exit_or_kill(
  "/tmp/beryl-chrome-at-deadline",
  timeout_seconds: 0.1,
  poll_interval_seconds: 0.05,
  clock: -> { now },
  sleeper: ->(duration) { sleeps << duration; now += duration },
  finder: ->(_pattern) { polls += 1; polls <= 2 ? "5100\n" : "" },
  killer: ->(pattern) { kills << pattern; true }
)
assert_equal([], result, "at-deadline survivors")
assert_equal(3, polls, "at-deadline poll count")
assert_equal([0.05, 0.05], sleeps, "at-deadline sleeps")
assert_equal([], kills, "at-deadline kills")

# 4. Persistent survivor past the deadline: kills once with SIGKILL and reports survivor PIDs.
now = 400.0
sleeps = []
kills = []
polls = 0
result = InteropChromeCleanup.wait_for_exit_or_kill(
  "/tmp/beryl-chrome-survivor",
  timeout_seconds: 0.15,
  poll_interval_seconds: 0.05,
  clock: -> { now },
  sleeper: ->(duration) { sleeps << duration; now += duration },
  finder: ->(_pattern) { polls += 1; "6101\n6102\n" },
  killer: ->(pattern) { kills << pattern; true }
)
assert_equal(%w[6101 6102], result, "persistent survivors")
assert_equal(4, polls, "persistent poll count")
assert_equal([0.05, 0.05, 0.05], sleeps, "persistent sleeps")
assert_equal(["--user-data-dir=/tmp/beryl-chrome-survivor"], kills, "persistent kills")

puts "chrome_cleanup_test: 4 cases ok"
