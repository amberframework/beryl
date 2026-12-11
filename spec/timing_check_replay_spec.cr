require "./spec_helper"

describe TimingCheckReplay do
  describe ".generator" do
    it "gives the same draws for the same seed and stream, and other draws for another stream" do
      first = Bytes.new(32)
      again = Bytes.new(32)
      other_stream = Bytes.new(32)
      TimingCheckReplay.generator(36_u64).random_bytes(first)
      TimingCheckReplay.generator(36_u64).random_bytes(again)
      TimingCheckReplay.generator(37_u64).random_bytes(other_stream)

      again.should eq(first)
      other_stream.should_not eq(first)
    end
  end

  describe "#draw" do
    it "records an input of up to 64 bytes in hex and a longer one by its SHA-256" do
      replay = TimingCheckReplay.new(36_u64)
      generator = TimingCheckReplay.generator(36_u64)
      short_input = replay.draw("digest", 32, generator)
      long_input = replay.draw("fixed ciphertext", 65, generator)

      replay.list_of_inputs.should eq([
        {"digest", short_input.hexstring},
        {"fixed ciphertext", "65 bytes, SHA-256 #{Beryl::Crypto::V1::SHA256.digest(long_input).hexstring}"},
      ])
    end
  end

  describe "#message" do
    it "names the seed, the stream, the classes and every input" do
      replay = TimingCheckReplay.new(36_u64)
      replay.class_description = "P-256 signing, nonce 1 against random nonces"
      replay.note("private key", Bytes[1, 2, 255])
      replay.note("mask y", "drawn from the seed")

      replay.message.should eq("replay with BERYL_CONSTANT_TIME_SEED=#{TimingCheckReplay.seed_text} (stream 36); " \
                               "classes: P-256 signing, nonce 1 against random nonces; private key: 0102ff; mask y: drawn from the seed")
    end
  end
end

describe TimingLeakMeasurement do
  describe "#run_exactly" do
    it "measures every run asked for and gives a positive t when the first class is slower" do
      measurement, generator = TimingLeakMeasurement.for_stream(10_240, 90_u64)
      list_of_classes_in_batch = Array(Bool).new(TimingLeakMeasurement::BATCH_SIZE, false)
      sink = 0_u64
      fill_batch = ->(list_of_classes : Array(Bool)) do
        list_of_classes.each_with_index { |is_second_class, slot| list_of_classes_in_batch[slot] = is_second_class }
        nil
      end
      prepare = ->(slot : Int32) { nil }

      measurement.run_exactly(3, fill_batch, prepare) do |slot|
        # The planted difference: the first class does twenty times the work.
        rounds = list_of_classes_in_batch[slot] ? 50 : 1_000
        rounds.times { |index| sink = (sink &* 6364136223846793005_u64) &+ index }
      end

      sink.should_not eq(42_u64)
      measurement.list_of_run_summaries.size.should eq(3)
      measurement.list_of_absolute_t.size.should eq(3)
      measurement.list_of_run_summaries.each do |summary|
        summary.signed_t.should be > TimingLeakMeasurement::LEAK_THRESHOLD
        summary.first_class_mean_nanoseconds.should be > summary.second_class_mean_nanoseconds
      end
      measurement.shows_no_leak?.should be_false
      measurement.replay.stream.should eq(90_u64)
    end
  end
end
