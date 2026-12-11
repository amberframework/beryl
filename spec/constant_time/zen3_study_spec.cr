require "./signature_timing_spec"

# Study-only examples (investigation branch): ML-DSA-87's response step
# under classes that tell a code path from a host effect, built into the
# same binary as CI's checks.
if RequestedSpecTag.includes?("constant_time")
  describe "Zen 3 study, ML-DSA-87 response step", tags: "constant_time" do
    it "study: sparse s₁ (one coefficient in eight kept) against random s₁" do
      eta = SignatureTimingCheck::PARAMETERS.eta
      measurement = SignatureTimingCheck.measure_response(78_u64) do |list_of_secrets, count, list_of_classes, generator|
        list_of_classes.each_with_index do |is_second_class, slot|
          target = SignatureTimingCheck.slot_of(list_of_secrets, slot, count)
          count.times do |index|
            drawn = generator.rand(-eta..eta)
            is_kept = is_second_class || generator.rand(8) == 0
            target[index] = is_kept ? drawn : 0
          end
        end
      end
      HmacTimingCheck.report("study: ML-DSA-87 response step, sparse s₁ against random s₁", measurement)
    end

    it "study: random s₁ against random s₁ (A/A)" do
      eta = SignatureTimingCheck::PARAMETERS.eta
      measurement = SignatureTimingCheck.measure_response(79_u64) do |list_of_secrets, count, list_of_classes, generator|
        list_of_classes.each_with_index do |is_second_class, slot|
          target = SignatureTimingCheck.slot_of(list_of_secrets, slot, count)
          count.times { |index| target[index] = generator.rand(-eta..eta) }
        end
      end
      HmacTimingCheck.report("study: ML-DSA-87 response step, random s₁ against random s₁", measurement)
    end
  end
end
