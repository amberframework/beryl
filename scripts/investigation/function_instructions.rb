# TEMPORARY: investigating an intermittent timing-check failure on one
# runner family. Not for merging.
#
# Reads `objdump -d` output and, for each function the response-step check
# times, prints its size, every conditional jump with its target, every
# division, and a count of each mnemonic.
PATTERNS = [
  "PolynomialRing::ntt<",
  "PolynomialRing::inverse_ntt<",
  "PolynomialRing::add_pointwise_product<",
  "PolynomialRing::any_at_least?<",
  "signature_timing_spec.cr:8",
  "signature_timing_spec.cr:9",
].freeze

functions = {}
current = nil
File.foreach(ARGV[0], encoding: "UTF-8") do |line|
  if (match = line.match(/^([0-9a-f]+) <(.+)>:$/))
    name = match[2]
    current = PATTERNS.any? { |pattern| name.include?(pattern) } ? name : nil
    functions[current] = [] if current
  elsif current && (match = line.match(/^\s+([0-9a-f]+):\s+(\S+)\s*(.*)$/))
    functions[current] << [match[1], match[2], match[3]]
  end
end

functions.each do |name, instructions|
  counts = Hash.new(0)
  instructions.each { |_, mnemonic, _| counts[mnemonic] += 1 }
  divisions = instructions.select { |_, mnemonic, _| mnemonic =~ /div/ }
  jumps = instructions.select { |_, mnemonic, _| mnemonic =~ /^j(?!mp)/ }
  calls = instructions.select { |_, mnemonic, _| mnemonic.start_with?("call") }
  puts "FUNCTION #{name}: #{instructions.size} instructions, #{divisions.size} divisions, #{jumps.size} conditional jumps, #{calls.size} calls"
  jumps.each { |address, mnemonic, operands| puts "  JUMP #{address} #{mnemonic} #{operands}" }
  divisions.each { |address, mnemonic, operands| puts "  DIVISION #{address} #{mnemonic} #{operands}" }
  calls.each { |address, mnemonic, operands| puts "  CALL #{address} #{mnemonic} #{operands}" }
  puts "  MNEMONICS #{counts.sort_by { |_, count| -count }.map { |mnemonic, count| "#{mnemonic}=#{count}" }.join(" ")}"
end
puts "NO MATCHING FUNCTIONS" if functions.empty?
