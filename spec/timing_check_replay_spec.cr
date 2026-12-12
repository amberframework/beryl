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
  describe ".recorded_measurements_per_class" do
    it "rounds positive requests up to a whole number of half-batches" do
      TimingLeakMeasurement.recorded_measurements_per_class(1_000).should eq(1_024_i64)
      TimingLeakMeasurement.recorded_measurements_per_class(10_240).should eq(10_240_i64)
    end

    context "at the boundary: smallest positive request and Welch's t cutoff" do
      it "rounds 1 to 512, 9_728 to 9_728 (below 10_000), and 9_729 to 10_240 (at least 10_000)" do
        TimingLeakMeasurement.recorded_measurements_per_class(1).should eq(512_i64)
        TimingLeakMeasurement.recorded_measurements_per_class(512).should eq(512_i64)
        TimingLeakMeasurement.recorded_measurements_per_class(513).should eq(1_024_i64)
        TimingLeakMeasurement.recorded_measurements_per_class(9_728).should eq(9_728_i64)
        TimingLeakMeasurement.recorded_measurements_per_class(9_729).should eq(10_240_i64)
        TimingLeakMeasurement::MINIMUM_MEASUREMENTS_FOR_VERDICT.should eq(9_729)
      end
    end

    context "just past the boundary: zero and negative requests" do
      it "refuses 0 and -1 with ArgumentError and does not claim streams in .for_stream" do
        [0, -1].each do |invalid_count|
          expected = "measurements_per_class must be positive, not #{invalid_count}"

          error = expect_raises(ArgumentError) { TimingLeakMeasurement.recorded_measurements_per_class(invalid_count) }
          error.message.should eq(expected)

          init_error = expect_raises(ArgumentError) { TimingLeakMeasurement.new(invalid_count, Random::PCG32.new(1_u64, 92_u64)) }
          init_error.message.should eq(expected)

          stream_error = expect_raises(ArgumentError) { TimingLeakMeasurement.for_stream(invalid_count, 92_u64) }
          stream_error.message.should eq(expected)
        end

        # Stream 92 remains unclaimed after the invalid requests above.
        measurement, _ = TimingLeakMeasurement.for_stream(9_729, 92_u64)
        measurement.replay.stream.should eq(92_u64)
      end
    end
  end

  describe "#run" do
    it "runs at the smallest verdict-capable request (9_729 -> 10_240 observations) and detects a planted leak" do
      measurement, _ = TimingLeakMeasurement.for_stream(9_729, 93_u64)
      list_of_classes_in_batch = Array(Bool).new(TimingLeakMeasurement::BATCH_SIZE, false)
      sink = 0_u64
      fill_batch = ->(list_of_classes : Array(Bool)) do
        list_of_classes.each_with_index { |is_second_class, slot| list_of_classes_in_batch[slot] = is_second_class }
        nil
      end
      prepare = ->(_slot : Int32) { nil }

      measurement.run(fill_batch, prepare) do |slot|
        rounds = list_of_classes_in_batch[slot] ? 50 : 1_000
        rounds.times { |index| sink = (sink &* 6364136223846793005_u64) &+ index }
      end

      sink.should_not eq(42_u64)
      measurement.list_of_run_summaries.size.should eq(2)
      measurement.list_of_run_summaries.each do |summary|
        summary.first_class_count.should eq(10_240_i64)
        summary.second_class_count.should eq(10_240_i64)
        summary.signed_t.should be > TimingLeakMeasurement::LEAK_THRESHOLD
      end
      measurement.shows_no_leak?.should be_false
    end

    context "at the boundary: smallest verdict-capable count (9_729) with identical classes" do
      it "records 10_240 observations per class and allows shows_no_leak? to pass" do
        measurement, _ = TimingLeakMeasurement.for_stream(9_729, 94_u64)
        fill_batch = ->(_list_of_classes : Array(Bool)) { nil }
        prepare = ->(_slot : Int32) { nil }
        sink = 0_u64

        measurement.run(fill_batch, prepare) do |slot|
          sink = (sink &* 6364136223846793005_u64) &+ slot.to_u64
        end

        sink.should_not eq(42_u64)
        measurement.list_of_run_summaries.size.should be >= TimingLeakMeasurement::RUNS_TO_DECIDE
        measurement.list_of_run_summaries.each do |summary|
          summary.first_class_count.should eq(10_240_i64)
          summary.second_class_count.should eq(10_240_i64)
        end
        measurement.shows_no_leak?.should be_true
      end
    end

    context "just past the boundary: 9_728 requested observations (rounds to 9_728 < 10_000)" do
      it "refuses to issue a statistical verdict with ArgumentError" do
        measurement, _ = TimingLeakMeasurement.for_stream(9_728, 95_u64)
        fill_batch = ->(_list_of_classes : Array(Bool)) { nil }
        prepare = ->(_slot : Int32) { nil }

        error = expect_raises(ArgumentError) do
          measurement.run(fill_batch, prepare) { |_slot| }
        end
        error.message.should eq(
          "measurements_per_class must be at least 9729 to record 10000 observations per class for Welch's t, not 9728"
        )
        measurement.shows_no_leak?.should be_false
      end
    end
  end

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

    context "at the boundary: count-only studies below the 10_000-observation Welch's t threshold" do
      it "rounds 1_000 to 1_024 and 9_728 to 9_728 without returning a clean shows_no_leak? verdict" do
        fill_batch = ->(_list_of_classes : Array(Bool)) { nil }
        prepare = ->(_slot : Int32) { nil }

        small_measurement, _ = TimingLeakMeasurement.for_stream(1_000, 91_u64)
        small_measurement.run_exactly(2, fill_batch, prepare) { |_slot| }
        small_measurement.list_of_run_summaries.each do |summary|
          summary.first_class_count.should eq(1_024_i64)
          summary.second_class_count.should eq(1_024_i64)
        end
        small_measurement.shows_no_leak?.should be_false

        cutoff_measurement, _ = TimingLeakMeasurement.for_stream(9_728, 96_u64)
        cutoff_measurement.run_exactly(2, fill_batch, prepare) { |_slot| }
        cutoff_measurement.list_of_run_summaries.each do |summary|
          summary.first_class_count.should eq(9_728_i64)
          summary.second_class_count.should eq(9_728_i64)
        end
        cutoff_measurement.shows_no_leak?.should be_false
      end
    end

    context "just past the boundary: nonpositive run_count" do
      it "refuses 0 and -1 with ArgumentError" do
        measurement = TimingLeakMeasurement.new(1_000, Random::PCG32.new(1_u64, 97_u64))
        fill_batch = ->(_list_of_classes : Array(Bool)) { nil }
        prepare = ->(_slot : Int32) { nil }

        [0, -1].each do |invalid_runs|
          error = expect_raises(ArgumentError) do
            measurement.run_exactly(invalid_runs, fill_batch, prepare) { |_slot| }
          end
          error.message.should eq("run_count must be positive, not #{invalid_runs}")
        end
      end
    end
  end
end
