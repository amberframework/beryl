require "./hmac_timing_spec"

# Investigation branch only: a check that fails on every host (an early-exit
# comparison timed as if it were constant time), to exercise CI's replay of
# a failed check on a fresh runner.
if RequestedSpecTag.includes?("constant_time")
  describe "replay demonstration", tags: "constant_time" do
    it "a planted early-exit comparison fails here and again on the fresh runner" do
      measurement, generator = TimingLeakMeasurement.for_stream(200_000, 95_u64)
      secret = measurement.replay.draw("secret", 32, generator)
      list_of_candidates = Bytes.new(TimingLeakMeasurement::BATCH_SIZE * 32)
      fill_batch = ->(list_of_classes : Array(Bool)) do
        list_of_classes.each_with_index do |is_second_class, slot|
          candidate = HmacTimingCheck.slot_of(list_of_candidates, slot, 32)
          secret.copy_to(candidate)
          candidate[is_second_class ? 0 : 31] ^= 1_u8
        end
        nil
      end
      prepare = ->(slot : Int32) { nil }
      measurement.run(fill_batch, prepare) do |slot|
        HmacTimingCheck.slot_of(list_of_candidates, slot, 32) == secret
      end
      HmacTimingCheck.report("replay demonstration, planted early-exit comparison", measurement)
      measurement.shows_no_leak?.should be_true, measurement.replay.message
    end
  end
end
