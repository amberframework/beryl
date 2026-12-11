require "file_utils"
require "../../spec_helper"

# The ARMv8 and x86-64 assembly macros (`armv8_*_instructions.cr`,
# `x86_64_*_instructions.cr`) assemble their text at compile time. This spec
# builds `spec/probes/assembly_templates.cr`, which reaches every expansion
# of those macros, for each processor, and compares the assembly text in the
# LLVM IR of Beryl's functions with the text recorded below: the sha256 of
# every distinct inline assembly string and its constraints, sorted, one per
# line.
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
    "aarch64-apple-darwin"     => {43, "e8199b945b67d71c49ba55da83188ce1070b5cad1cb5c8a4cb057c57590b486c"},
    "x86_64-unknown-linux-gnu" => {71, "b5a11724eb0c5ef5dafafe2ae4dad5cd020cb09f50150ef495d2690321e17b3f"},
  }

  # LLVM prints inline assembly as `asm [sideeffect ...] "TEXT", "CONSTRAINTS"`.
  INLINE_ASSEMBLY = /\basm (?:[a-z]+ )*"([^"]*)", "([^"]*)"/

  # The compiler that runs this spec, or the one CRYSTAL names.
  def self.compiler : String
    ENV["CRYSTAL"]? || Process.find_executable("crystal-alpha") || "crystal"
  end

  # Builds the probe for *target* and returns the distinct inline assembly
  # of Beryl's own functions, sorted. The standard library's assembly (fiber
  # switching and the like) is left out: it changes between Crystal releases.
  def self.list_of_assembly_for(target : String) : Array(String)
    directory = Path[Dir.tempdir, "beryl-assembly-templates-#{Random::Secure.hex(6)}"]
    Dir.mkdir_p(directory)
    begin
      output = IO::Memory.new
      status = Process.run(compiler, ["build", "--cross-compile", "--target", target, "--emit", "llvm-ir",
                                      "--no-debug", "--single-module", PROBE.to_s, "-o", (directory / "probe").to_s],
        output: output, error: output)
      raise "#{compiler} could not build #{PROBE} for #{target}:\n#{output}" unless status.success?

      list_of_assembly = [] of String
      is_in_beryl = false
      File.each_line(directory / "probe.ll") do |line|
        is_in_beryl = line.includes?("Beryl::") if line.starts_with?("define ")
        next unless is_in_beryl

        line.scan(INLINE_ASSEMBLY) { |match| list_of_assembly << "#{match[1]}\t#{match[2]}" }
      end
      list_of_assembly.uniq!.sort!
    ensure
      FileUtils.rm_rf(directory)
    end
  end
end

# The probe is built without the `-D` flags of this run, so a run that selects
# other code with a flag (CI runs the suite again under each) would repeat the
# same comparison; only the plain suite makes it.
{% unless flag?(:beryl_portable_hashes) || flag?(:beryl_portable_ciphers) || flag?(:beryl_portable_curves) ||
            flag?(:beryl_portable_rsa) || flag?(:beryl_without_avx512) || flag?(:beryl_without_avx2) ||
            flag?(:beryl_without_mulx) || flag?(:beryl_without_eor3) || flag?(:beryl_without_data_independent_timing) %}
  describe "the assembly macros" do
    AssemblyTemplates::RECORDED_ASSEMBLY_BY_TARGET.each do |target, recorded|
      it "expand to the recorded assembly for #{target}" do
        list_of_assembly = AssemblyTemplates.list_of_assembly_for(target)
        digest = Beryl::Crypto::V1::SHA256.digest(list_of_assembly.join("\n")).hexstring
        {list_of_assembly.size, digest}.should eq(recorded)
      end
    end
  end
{% end %}
