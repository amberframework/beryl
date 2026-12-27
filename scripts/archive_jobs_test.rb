# frozen_string_literal: true

require "yaml"

def verify_archive_jobs(expected)
  actual = {}
  Dir[".github/workflows/*.yml"].sort.each do |file|
    jobs = YAML.safe_load(File.read(file), aliases: true).fetch("jobs")
    jobs.each do |job, definition|
      steps = definition.fetch("steps", [])
      index = steps.each_index.select do |i|
        steps[i]["run"].to_s.lines.any? { |line| line.strip == "bash scripts/install_archives.sh" }
      end
      next if index.empty?
      name = "#{File.basename(file)} #{job}"
      raise "more than one installer for #{name}" unless index.size == 1
      first_use = steps.index do |step|
        step["run"].to_s.match?(/(?:^|\s)(?:make dependencies|minecart install|shards install|crystal(?:-alpha)? (?:spec|build|docs|tool)|(?:ruby |bash )?scripts\/(?:coverage(?:_test)?\.sh|generate_field_arithmetic\.rb|(?:interop|bogo|tlsfuzzer)\/run_\w+\.rb))\b/)
      end
      raise "late install for #{name}" if first_use && first_use < index.first
      actual[name] = true
    end
  end
  raise "archive job roster differs: #{expected - actual.keys}, #{actual.keys - expected}" unless expected.sort == actual.keys.sort
  puts "Archive job roster passed for #{actual.size} jobs"
end
verify_archive_jobs([
  'ci.yml spec',
  'ci.yml aarch64',
  'ci.yml rsa-differential-x86-64',
  'ci.yml rsa-differential-aarch64',
  'ci.yml cipher-differential-x86-64',
  'ci.yml cipher-differential-portable',
  'ci.yml cipher-differential-aarch64',
  'ci.yml curve-differential-x86-64',
  'ci.yml curve-differential-aarch64',
  'ci.yml kem-differential-x86-64',
  'ci.yml kem-differential-aarch64',
  'ci.yml certificates',
  'ci.yml tls-fuzz',
  'ci.yml tls-interop',
  'ci.yml tls-bogo',
  'ci.yml tls-tlsfuzzer',
  'ci.yml differential',
  'coverage.yml coverage',
])
