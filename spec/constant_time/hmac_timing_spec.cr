require "../spec_helper"

# Constant-time check of HMAC, by timing (see `TimingLeakMeasurement`).
#
#     crystal-alpha spec --release --tag constant_time
#
# 10,000,000 measurements per class by default
# (BERYL_CONSTANT_TIME_MEASUREMENTS overrides it). A debug build is not
# what ships and is not worth timing; build with --release.
module HmacTimingCheck
  DEFAULT_MEASUREMENTS_PER_CLASS = 10_000_000
  BATCH_SIZE                     = TimingLeakMeasurement::BATCH_SIZE
  TAG_BYTESIZE                   = 32
  KEY_BYTESIZE                   = 32

  def self.measurements_per_class : Int32
    ENV["BERYL_CONSTANT_TIME_MEASUREMENTS"]?.try(&.to_i) || DEFAULT_MEASUREMENTS_PER_CLASS
  end

  # Prints one line per check: the verdict, each run's |t| and signed t
  # (negative when the first class ran faster) with the two classes' mean
  # times, and the seed and stream that replay it. A leak also prints the
  # replay line with the key and fixed inputs (`TimingCheckReplay`).
  def self.report(description : String, measurement : TimingLeakMeasurement) : Nil
    replay = measurement.replay
    replay.class_description = description
    list_of_runs = measurement.list_of_run_summaries.map do |summary|
      "t #{summary.signed_t.round(2)} (#{summary.first_class_mean_nanoseconds.round(1)} ns [n=#{summary.first_class_count}] against #{summary.second_class_mean_nanoseconds.round(1)} ns [n=#{summary.second_class_count}])"
    end
    first_summary = measurement.list_of_run_summaries.first?
    actual_counts = first_summary ? "#{first_summary.first_class_count}/#{first_summary.second_class_count}" : "0/0"
    STDOUT.puts "constant time, #{description}: #{actual_counts} recorded measurements per class (requested #{measurement.measurements_per_class}), " \
                "largest |t| per run = #{measurement.list_of_absolute_t.map(&.round(2)).join(", ")}, " \
                "#{measurement.shows_no_leak? ? "no leak" : "leak"} by two runs of three (a leak shows as #{TimingLeakMeasurement::LEAK_THRESHOLD} or more); " \
                "runs: #{list_of_runs.join(", ")}; #{replay.seed_and_stream}"
    STDOUT.puts "constant time, #{replay.message}" unless measurement.shows_no_leak?
  end

  # Returns slot number *slot* of a batch laid out end to end in *storage*.
  def self.slot_of(storage : Bytes, slot : Int32, bytesize : Int32) : Bytes
    storage[slot * bytesize, bytesize]
  end
end

private alias HMACSHA256 = Beryl::Crypto::V1::HMAC(Beryl::Crypto::V1::SHA256)

if RequestedSpecTag.includes?("constant_time")
  describe "HMAC timing", tags: "constant_time" do
    # Shared by the checks below, drawn from the seed's stream 0.
    shared_generator = TimingCheckReplay.claimed_generator(0_u64)
    key = Bytes.new(HmacTimingCheck::KEY_BYTESIZE)
    shared_generator.random_bytes(key)
    message = Bytes.new(48)
    shared_generator.random_bytes(message)
    correct_tag = HMACSHA256.authenticate(message, key: key)

    it "verify takes the same time for the right tag and for a random tag" do
      measurement, generator = TimingLeakMeasurement.for_stream(HmacTimingCheck.measurements_per_class, 1_u64)
      measurement.replay.note("key", key)
      measurement.replay.note("message", message)
      authentication = HMACSHA256.new(key)
      list_of_candidate_tags = Bytes.new(HmacTimingCheck::BATCH_SIZE * HmacTimingCheck::TAG_BYTESIZE)

      fill_batch = ->(list_of_classes : Array(Bool)) do
        generator.random_bytes(list_of_candidate_tags)
        list_of_classes.each_with_index do |is_second_class, slot|
          next if is_second_class
          correct_tag.copy_to(HmacTimingCheck.slot_of(list_of_candidate_tags, slot, HmacTimingCheck::TAG_BYTESIZE))
        end
        nil
      end
      prepare = ->(slot : Int32) do
        authentication.reset
        authentication.update(message)
        nil
      end
      measurement.run(fill_batch, prepare) do |slot|
        authentication.verify(HmacTimingCheck.slot_of(list_of_candidate_tags, slot, HmacTimingCheck::TAG_BYTESIZE))
      end

      HmacTimingCheck.report("verify, right tag against random tag", measurement)
      measurement.shows_no_leak?.should be_true, measurement.replay.message
    end

    it "verify takes the same time for a tag that matches up to its last byte and one that fails at its first" do
      measurement, generator = TimingLeakMeasurement.for_stream(HmacTimingCheck.measurements_per_class, 2_u64)
      measurement.replay.note("key", key)
      measurement.replay.note("message", message)
      authentication = HMACSHA256.new(key)
      list_of_candidate_tags = Bytes.new(HmacTimingCheck::BATCH_SIZE * HmacTimingCheck::TAG_BYTESIZE)

      fill_batch = ->(list_of_classes : Array(Bool)) do
        list_of_classes.each_with_index do |is_second_class, slot|
          candidate_tag = HmacTimingCheck.slot_of(list_of_candidate_tags, slot, HmacTimingCheck::TAG_BYTESIZE)
          correct_tag.copy_to(candidate_tag)
          candidate_tag[is_second_class ? 0 : HmacTimingCheck::TAG_BYTESIZE - 1] ^= 0x01_u8
        end
        nil
      end
      prepare = ->(slot : Int32) do
        authentication.reset
        authentication.update(message)
        nil
      end
      measurement.run(fill_batch, prepare) do |slot|
        authentication.verify(HmacTimingCheck.slot_of(list_of_candidate_tags, slot, HmacTimingCheck::TAG_BYTESIZE))
      end

      HmacTimingCheck.report("verify, last byte wrong against first byte wrong", measurement)
      measurement.shows_no_leak?.should be_true, measurement.replay.message
    end

    it "keying takes the same time for an all-zero key and for random keys" do
      measurement, generator = TimingLeakMeasurement.for_stream(HmacTimingCheck.measurements_per_class, 3_u64)
      measurement.replay.note("key", key)
      measurement.replay.note("message", message)
      list_of_keys = Bytes.new(HmacTimingCheck::BATCH_SIZE * HmacTimingCheck::KEY_BYTESIZE)

      fill_batch = ->(list_of_classes : Array(Bool)) do
        generator.random_bytes(list_of_keys)
        list_of_classes.each_with_index do |is_second_class, slot|
          next if is_second_class
          HmacTimingCheck.slot_of(list_of_keys, slot, HmacTimingCheck::KEY_BYTESIZE).fill(0_u8)
        end
        nil
      end
      prepare = ->(slot : Int32) { nil }
      measurement.run(fill_batch, prepare) do |slot|
        HMACSHA256.new(HmacTimingCheck.slot_of(list_of_keys, slot, HmacTimingCheck::KEY_BYTESIZE))
      end

      HmacTimingCheck.report("keying, all-zero key against random keys", measurement)
      measurement.shows_no_leak?.should be_true, measurement.replay.message
    end

    it "authenticating takes the same time under an all-zero key and under random keys" do
      measurement, generator = TimingLeakMeasurement.for_stream(HmacTimingCheck.measurements_per_class, 4_u64)
      measurement.replay.note("key", key)
      measurement.replay.note("message", message)
      list_of_keys = Bytes.new(HmacTimingCheck::BATCH_SIZE * HmacTimingCheck::KEY_BYTESIZE)
      tag = Bytes.new(HmacTimingCheck::TAG_BYTESIZE)
      authentication = HMACSHA256.new(key)

      fill_batch = ->(list_of_classes : Array(Bool)) do
        generator.random_bytes(list_of_keys)
        list_of_classes.each_with_index do |is_second_class, slot|
          next if is_second_class
          HmacTimingCheck.slot_of(list_of_keys, slot, HmacTimingCheck::KEY_BYTESIZE).fill(0_u8)
        end
        nil
      end
      prepare = ->(slot : Int32) do
        authentication = HMACSHA256.new(HmacTimingCheck.slot_of(list_of_keys, slot, HmacTimingCheck::KEY_BYTESIZE))
        nil
      end
      measurement.run(fill_batch, prepare) do |slot|
        authentication.update(message)
        authentication.final(tag)
      end

      HmacTimingCheck.report("update and final, all-zero key against random keys", measurement)
      measurement.shows_no_leak?.should be_true, measurement.replay.message
    end
  end
end
