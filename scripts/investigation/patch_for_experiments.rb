# TEMPORARY (investigation): makes the ChaCha20 example of
# cipher_timing_spec.cr run the experiments in chacha20_experiment.cr, so
# they are built into the same spec binary as the CI check.
path = "spec/constant_time/cipher_timing_spec.cr"
source = File.read(path)
start_marker = "    it \"ChaCha20 takes the same time under an all-zero key and under random keys\" do\n"
end_marker = "      HmacTimingCheck.report(\"ChaCha20 of 64 bytes, all-zero key against random keys\", measurement)\n      measurement.shows_no_leak?.should be_true\n    end\n"
first = source.index(start_marker) or abort "start not found"
last = source.index(end_marker, first) or abort "end not found"
source[first...(last + end_marker.size)] = start_marker + "      ChaCha20Experiment.run_listed_variants\n    end\n"
source = source.sub("require \"./hmac_timing_spec\"\n", "require \"./hmac_timing_spec\"\nrequire \"./chacha20_experiment\"\n")
File.write(path, source)
