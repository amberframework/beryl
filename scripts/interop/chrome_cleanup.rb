# frozen_string_literal: true

require "open3"

# Cleans up headless Chrome helper processes that outlive a killed parent
# browser (for instance, helpers that called setsid).
module InteropChromeCleanup
  DEFAULT_TIMEOUT_SECONDS = 2.0
  DEFAULT_POLL_INTERVAL_SECONDS = 0.05

  # Polls for up to *timeout_seconds* for any process whose command line names
  # *profile* to exit. Returns an empty array if every process exits in time;
  # otherwise kills the survivors with SIGKILL and returns their PID strings.
  def self.wait_for_exit_or_kill(
    profile,
    timeout_seconds: DEFAULT_TIMEOUT_SECONDS,
    poll_interval_seconds: DEFAULT_POLL_INTERVAL_SECONDS,
    clock: -> { Process.clock_gettime(Process::CLOCK_MONOTONIC) },
    sleeper: ->(duration) { sleep(duration) },
    finder: ->(pattern) { Open3.capture2("pgrep", "-f", "--", pattern).first },
    killer: ->(pattern) { system("pkill", "-KILL", "-f", "--", pattern) }
  )
    pattern = "--user-data-dir=#{profile}"
    deadline = clock.call + timeout_seconds
    survivors = []
    loop do
      survivors = finder.call(pattern).to_s.split
      return [] if survivors.empty?
      break if clock.call >= deadline

      sleeper.call(poll_interval_seconds)
    end
    killer.call(pattern)
    survivors
  end
end
