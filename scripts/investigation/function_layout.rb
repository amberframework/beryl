# TEMPORARY: investigating an intermittent timing-check failure on one
# runner family. Not for merging.
#
# Reads `objdump -d` output of one binary (ARGV[0]) and prints, for each
# function on the response step's path, its start address and its
# alignment, and for each loop (a jump back to an earlier address inside
# the function) the loop head's alignment, the back branch's address and
# the loop's length in bytes. ARGV[1] labels the lines.
PATTERNS = [
  "ModuleLatticeDigitalSignature::PolynomialRing::ntt<",
  "ModuleLatticeDigitalSignature::PolynomialRing::inverse_ntt<",
  "ModuleLatticeDigitalSignature::PolynomialRing::add_pointwise_product<",
  "ModuleLatticeDigitalSignature::PolynomialRing::any_at_least?<",
  "signature_timing_spec.cr:88",
  "response_step_experiment.cr:1",
  "response_step_experiment_first_layout.cr:1",
  "ResponseStepExperiment::ntt_at_offset_",
].freeze

label = ARGV[1] || ARGV[0]
functions = {}
current = nil
File.foreach(ARGV[0], encoding: "UTF-8") do |line|
  if (match = line.match(/^([0-9a-f]+) <(.+)>:$/))
    name = match[2]
    current = PATTERNS.any? { |pattern| name.include?(pattern) } && name.start_with?("~procProc(Int32", "*Beryl", "*ResponseStepExperiment") ? name : nil
    functions[current] = { start: match[1].to_i(16), instructions: [] } if current
  elsif current && (match = line.match(/^\s+([0-9a-f]+):\s+(\S+)\s*(.*)$/))
    functions[current][:instructions] << [match[1].to_i(16), match[2], match[3]]
  end
end

functions.each do |name, function|
  start = function[:start]
  last = function[:instructions].last
  size = last ? last[0] - start : 0
  puts "LAYOUT #{label}: #{name} start 0x#{start.to_s(16)} (mod 64 = #{start % 64}) size #{size}"
  function[:instructions].each do |address, mnemonic, operands|
    next unless mnemonic.start_with?("j")

    target = operands[/^([0-9a-f]+)/, 1]&.to_i(16)
    next unless target && target < address && target >= start

    puts "  LOOP head 0x#{target.to_s(16)} (mod 64 = #{target % 64}, mod 32 = #{target % 32}) back-branch 0x#{address.to_s(16)} (mod 64 = #{address % 64}) #{mnemonic} bytes #{address - target}"
  end
end
puts "LAYOUT #{label}: no matching functions" if functions.empty?
