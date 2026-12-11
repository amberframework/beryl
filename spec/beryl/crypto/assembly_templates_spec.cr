require "file_utils"
require "../../spec_helper"

# The ARMv8 and x86-64 assembly macros (`armv8_*_instructions.cr`,
# `x86_64_*_instructions.cr`) assemble their text at compile time. This spec
# builds `spec/probes/assembly_templates.cr`, which reaches every expansion
# of those macros, for each processor, and compares the assembly text in the
# LLVM IR with the text recorded below: the sha256 of every distinct inline
# assembly string and its constraints, sorted, one per line.
#
# A change that rewrites how a macro builds its text must keep these values.
# A change to the assembly itself records the new value printed on failure,
# and says in its pull request why the instructions changed.
module AssemblyTemplates
  PROBE = Path[__DIR__, "..", "..", "probes", "assembly_templates.cr"].normalize

  # Processor target => {distinct inline assembly strings, sha256 of them}.
  # Recorded from main at 6870c38, before the templates were built from
  # arrays of pieces.
  RECORDED_ASSEMBLY_BY_TARGET = {
    "aarch64-apple-darwin"     => {44, "30e58ed01bf393731d20de4d73018ffb0d820f36b4ac48b08f2b83c5dab0d444"},
    "x86_64-unknown-linux-gnu" => {72, "45dabcbef00533b54821f4c6cf1c255ca48bf0ca63d4d262094196b2174cbc67"},
  }

  # LLVM prints inline assembly as `asm [sideeffect ...] "TEXT", "CONSTRAINTS"`.
  INLINE_ASSEMBLY = /\basm (?:[a-z]+ )*"([^"]*)", "([^"]*)"/

  # The compiler that runs this spec, or the one CRYSTAL names.
  def self.compiler : String
    ENV["CRYSTAL"]? || Process.find_executable("crystal-alpha") || "crystal"
  end

  # Builds the probe for *target* and returns its distinct inline assembly,
  # sorted.
  def self.list_of_assembly_for(target : String) : Array(String)
    directory = Path[Dir.tempdir, "beryl-assembly-templates-#{Random::Secure.hex(6)}"]
    Dir.mkdir_p(directory)
    begin
      output = IO::Memory.new
      status = Process.run(compiler, ["build", "--cross-compile", "--target", target, "--emit", "llvm-ir",
                                      "--no-debug", "--single-module", PROBE.to_s, "-o", (directory / "probe").to_s],
        output: output, error: output)
      raise "#{compiler} could not build #{PROBE} for #{target}:\n#{output}" unless status.success?

      intermediate_representation = File.read(directory / "probe.ll")
      intermediate_representation.scan(INLINE_ASSEMBLY).map { |match| "#{match[1]}\t#{match[2]}" }.uniq!.sort!
    ensure
      FileUtils.rm_rf(directory)
    end
  end
end

describe "the assembly macros" do
  AssemblyTemplates::RECORDED_ASSEMBLY_BY_TARGET.each do |target, recorded|
    it "expand to the recorded assembly for #{target}" do
      list_of_assembly = AssemblyTemplates.list_of_assembly_for(target)
      digest = Beryl::Crypto::V1::SHA256.digest(list_of_assembly.join("\n")).hexstring
      {list_of_assembly.size, digest}.should eq(recorded)
    end
  end
end
