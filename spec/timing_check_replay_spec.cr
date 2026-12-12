require "./spec_helper"

describe TimingCheckReplay do
  describe ".parse_seed" do
    it "reads back every seed .seed_text writes, at both edges and between" do
      [0_u64, 1_u64, 0x0123456789abcdef_u64, UInt64::MAX - 1, UInt64::MAX, TimingCheckReplay::SEED].each do |seed|
        TimingCheckReplay.parse_seed(TimingCheckReplay.seed_text(seed)).should eq(seed)
      end
    end

    it "reads a seed written in decimal" do
      TimingCheckReplay.parse_seed("18446744073709551615").should eq(UInt64::MAX)
      TimingCheckReplay.parse_seed("0").should eq(0_u64)
    end

    it "refuses one past the largest seed, a negative seed, and text that is not a number" do
      ["0x10000000000000000", "18446744073709551616", "-1", "0xg", "seed", ""].each do |seed_text|
        expect_raises(TimingCheckReplay::InvalidSeed, "BERYL_CONSTANT_TIME_SEED must be a 64-bit seed in decimal or 0x hex, not #{seed_text.inspect}") do
          TimingCheckReplay.parse_seed(seed_text)
        end
      end
    end
  end

  describe ".claim" do
    it "takes a stream once and refuses it the second time" do
      TimingCheckReplay.claim(9_001_u64)
      TimingCheckReplay.claim(9_002_u64)
      expect_raises(TimingCheckReplay::StreamClaimed, "timing-check stream 9001 is already taken by another check") do
        TimingCheckReplay.claim(9_001_u64)
      end
    end
  end

  describe ".seed_text" do
    it "writes 0x and sixteen hex digits" do
      TimingCheckReplay.seed_text(0_u64).should eq("0x0000000000000000")
      TimingCheckReplay.seed_text(UInt64::MAX).should eq("0xffffffffffffffff")
    end
  end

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
        summary.first_class_count.should eq(10_240_i64)
        summary.second_class_count.should eq(10_240_i64)
        summary.signed_t.should be > TimingLeakMeasurement::LEAK_THRESHOLD
        summary.first_class_mean_nanoseconds.should be > summary.second_class_mean_nanoseconds
      end
      measurement.shows_no_leak?.should be_false
      measurement.replay.stream.should eq(90_u64)
    end

    it "rounds non-multiple requests up so both classes reach at least the requested measurement count" do
      measurement, _ = TimingLeakMeasurement.for_stream(1_000, 91_u64)
      fill_batch = ->(_list_of_classes : Array(Bool)) { nil }
      prepare = ->(_slot : Int32) { nil }

      measurement.run_exactly(1, fill_batch, prepare) { |_slot| }

      summary = measurement.list_of_run_summaries.first
      summary.first_class_count.should eq(1_024_i64)
      summary.second_class_count.should eq(1_024_i64)
      summary.first_class_count.should be >= 1_000_i64
      summary.second_class_count.should be >= 1_000_i64
    end
  end
end
