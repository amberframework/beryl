# A statistical check that a function's running time does not depend on its
# secret input, after dudect (Reparaz, Balasch and Verbauwhede, 2017,
# https://eprint.iacr.org/2016/1123).
#
# The function is timed many times on inputs from two classes, picked at
# random for each measurement. Inputs are laid out a batch at a time before
# any of the batch is timed, and the step that runs between two timed calls
# is the same code for both classes, so the classes differ in nothing but
# the secret bytes the timed call reads. If the two classes' timings come from the
# same distribution, Welch's t statistic stays small; dudect reads |t| over
# 4.5 as evidence of a leak. Slow outliers (interrupts, garbage collection)
# are cut at a ladder of percentile thresholds, and the largest |t| over the
# uncut data and every threshold is the result of one run.
#
# A check is decided by two runs out of three, each a fresh measurement with
# its own classes and inputs: it passes when two runs stay under the bound
# and reports a leak when two reach it. A leak in the code shows in every
# run (the planted early-exit comparison gives |t| of 120 to 450 each
# time), while a shared CI runner can disturb a single run: on GitHub's
# AMD EPYC runners, cases that stay near 2 in most runs reach 4.5 to 7 in
# an occasional one (docs/crypto/public-key.md, "Timing on x86-64").
# The bound itself is never raised. CI decides a check that fails on its
# first runner by replaying it, with the same seed and inputs
# (`TimingCheckReplay`) and the same code, on a fresh runner
# (scripts/constant_time_failures.rb).
class TimingLeakMeasurement
  # dudect's bound: |t| under this shows no leak at this sample size.
  LEAK_THRESHOLD = 4.5

  WARM_UP_MEASUREMENT_COUNT        = 10_240
  BATCH_SIZE                       =  1_024
  HALF_BATCH_SIZE                  = BATCH_SIZE // 2
  CROP_THRESHOLD_COUNT             =        100
  RUN_COUNT                        =          3
  RUNS_TO_DECIDE                   =          2
  MINIMUM_OBSERVATIONS_FOR_VERDICT = 10_000_i64
  # Smallest requested count whose rounded-up batch count records at least
  # `MINIMUM_OBSERVATIONS_FOR_VERDICT` observations per class (19 * 512 + 1 = 9,729 -> 10,240).
  MINIMUM_MEASUREMENTS_FOR_VERDICT = (((MINIMUM_OBSERVATIONS_FOR_VERDICT - 1_i64) // HALF_BATCH_SIZE.to_i64) * HALF_BATCH_SIZE.to_i64 + 1_i64).to_i32

  # Mean and variance of one class under one threshold, kept as running sums.
  private struct RunningStatistic
    getter count = 0_i64
    @mean = 0.0
    @sum_of_squared_deviations = 0.0

    def add(value : Float64) : Nil
      @count += 1
      delta = value - @mean
      @mean += delta / @count
      @sum_of_squared_deviations += delta * (value - @mean)
    end

    def mean : Float64
      @mean
    end

    def variance : Float64
      @count > 1 ? @sum_of_squared_deviations / (@count - 1) : 0.0
    end
  end

  # What one run measured: the largest |t| over the uncut data and every
  # threshold, the signed t at that place (negative when the first class
  # ran faster), each class's mean over the uncut data in nanoseconds, and
  # each class's actual recorded measurement count.
  record RunSummary, largest_absolute_t : Float64, signed_t : Float64,
    first_class_mean_nanoseconds : Float64, second_class_mean_nanoseconds : Float64,
    first_class_count : Int64, second_class_count : Int64

  # The largest |t| of each run, in the order they ran.
  getter list_of_absolute_t = [] of Float64
  # The summary of each run, in the order they ran.
  getter list_of_run_summaries = [] of RunSummary
  getter measurements_per_class : Int32
  # What a failed check prints so it can be replayed (`TimingCheckReplay`).
  getter replay : TimingCheckReplay

  def initialize(@measurements_per_class : Int32, @generator : Random::PCG32, @replay : TimingCheckReplay = TimingCheckReplay.new)
    if @measurements_per_class <= 0
      raise ArgumentError.new("measurements_per_class must be positive, not #{@measurements_per_class}")
    end
    # Index 0 holds the uncut data; index n holds what is under threshold n.
    @statistics_of_first_class = Array(RunningStatistic).new(CROP_THRESHOLD_COUNT + 1) { RunningStatistic.new }
    @statistics_of_second_class = Array(RunningStatistic).new(CROP_THRESHOLD_COUNT + 1) { RunningStatistic.new }
    @list_of_crop_thresholds = [] of Float64
  end

  # Returns the actual observation count per class recorded by one run for
  # *requested* measurements per class, rounded up to a whole number of
  # `HALF_BATCH_SIZE` balanced batches. Raises `ArgumentError` when
  # *requested* is not positive.
  def self.recorded_measurements_per_class(requested : Int32) : Int64
    if requested <= 0
      raise ArgumentError.new("measurements_per_class must be positive, not #{requested}")
    end
    half_batch = HALF_BATCH_SIZE.to_i64
    ((requested.to_i64 + half_batch - 1_i64) // half_batch) * half_batch
  end

  # A measurement for the check numbered *stream*, with the generator it
  # draws every input from (`TimingCheckReplay`).
  # Raises `TimingCheckReplay::StreamClaimed` when another check of this
  # process already took *stream*: two checks on one stream would draw the
  # same inputs.
  def self.for_stream(measurements_per_class : Int32, stream : UInt64) : {TimingLeakMeasurement, Random::PCG32}
    recorded_measurements_per_class(measurements_per_class)
    generator = TimingCheckReplay.claimed_generator(stream)
    {new(measurements_per_class, generator, TimingCheckReplay.new(stream)), generator}
  end

  # The largest |t| over every run.
  def largest_absolute_t : Float64
    @list_of_absolute_t.max? || 0.0
  end

  # Measures until two runs agree: two under `LEAK_THRESHOLD` pass, two at
  # or over it are a leak. Each run times the block at least
  # `measurements_per_class` times per class, in batches of `BATCH_SIZE`.
  # Raises `ArgumentError` when the rounded observation count per class is
  # below `MINIMUM_OBSERVATIONS_FOR_VERDICT` (`measurements_per_class < 9_729`),
  # because Welch's t cannot reach a verdict on fewer than 10,000 samples.
  #
  # *fill_batch* is given the class of each slot of the coming batch (false
  # for the first class, true for the second) and lays out every slot's
  # input. *prepare* is given a slot number and readies the timed call; it
  # must do the same work for both classes. Only the block, which is given
  # the slot number, is timed.
  def run(fill_batch : Array(Bool) -> Nil, prepare : Int32 -> Nil, &timed : Int32 -> Nil) : Nil
    if self.class.recorded_measurements_per_class(@measurements_per_class) < MINIMUM_OBSERVATIONS_FOR_VERDICT
      raise ArgumentError.new(
        "measurements_per_class must be at least #{MINIMUM_MEASUREMENTS_FOR_VERDICT} to record #{MINIMUM_OBSERVATIONS_FOR_VERDICT} observations per class for Welch's t, not #{@measurements_per_class}"
      )
    end
    @list_of_absolute_t.clear
    @list_of_run_summaries.clear
    until leak_run_count >= RUNS_TO_DECIDE || clean_run_count >= RUNS_TO_DECIDE
      record_run(measure_once(fill_batch, prepare, timed))
    end
  end

  # Measures exactly *run_count* runs, whatever they show, for a study that
  # wants every run's numbers rather than a verdict. Raises `ArgumentError`
  # when *run_count* is not positive.
  def run_exactly(run_count : Int32, fill_batch : Array(Bool) -> Nil, prepare : Int32 -> Nil, &timed : Int32 -> Nil) : Nil
    if run_count <= 0
      raise ArgumentError.new("run_count must be positive, not #{run_count}")
    end
    @list_of_absolute_t.clear
    @list_of_run_summaries.clear
    run_count.times { record_run(measure_once(fill_batch, prepare, timed)) }
  end

  private def record_run(summary : RunSummary) : Nil
    @list_of_run_summaries << summary
    @list_of_absolute_t << summary.largest_absolute_t
  end

  private def leak_run_count : Int32
    @list_of_run_summaries.count do |summary|
      summary.first_class_count >= MINIMUM_OBSERVATIONS_FOR_VERDICT &&
        summary.second_class_count >= MINIMUM_OBSERVATIONS_FOR_VERDICT &&
        summary.largest_absolute_t >= LEAK_THRESHOLD
    end
  end

  private def clean_run_count : Int32
    @list_of_run_summaries.count do |summary|
      summary.first_class_count >= MINIMUM_OBSERVATIONS_FOR_VERDICT &&
        summary.second_class_count >= MINIMUM_OBSERVATIONS_FOR_VERDICT &&
        summary.largest_absolute_t < LEAK_THRESHOLD
    end
  end

  # One run from fresh statistics: a warm-up that sets the crop thresholds,
  # then the measurements. Returns the run's summary.
  private def measure_once(fill_batch : Array(Bool) -> Nil, prepare : Int32 -> Nil, timed : Int32 -> Nil) : RunSummary
    (CROP_THRESHOLD_COUNT + 1).times do |index|
      @statistics_of_first_class[index] = RunningStatistic.new
      @statistics_of_second_class[index] = RunningStatistic.new
    end
    list_of_classes = Array(Bool).new(BATCH_SIZE, false)
    list_of_warm_up_timings = Array(Float64).new(WARM_UP_MEASUREMENT_COUNT)
    (WARM_UP_MEASUREMENT_COUNT // BATCH_SIZE).times do
      time_one_batch(list_of_classes, fill_batch, prepare, timed) { |slot, nanoseconds| list_of_warm_up_timings << nanoseconds }
    end
    list_of_warm_up_timings.sort!
    @list_of_crop_thresholds = Array(Float64).new(CROP_THRESHOLD_COUNT) do |index|
      percentile = 1.0 - 0.5 ** (10.0 * (index + 1) / CROP_THRESHOLD_COUNT)
      list_of_warm_up_timings[(percentile * (list_of_warm_up_timings.size - 1)).to_i]
    end

    # Each batch carries exactly HALF_BATCH_SIZE slots of each class in a random
    # permutation, and ceiling division ensures every run records at least
    # @measurements_per_class observations in both classes.
    batch_count = self.class.recorded_measurements_per_class(@measurements_per_class) // HALF_BATCH_SIZE.to_i64
    batch_count.times do
      time_one_batch(list_of_classes, fill_batch, prepare, timed) { |slot, nanoseconds| record(list_of_classes[slot], nanoseconds) }
    end

    signed_t = (0..CROP_THRESHOLD_COUNT).map do |index|
      welch_t(@statistics_of_first_class[index], @statistics_of_second_class[index])
    end.max_by(&.abs)
    RunSummary.new(signed_t.abs, signed_t, @statistics_of_first_class[0].mean, @statistics_of_second_class[0].mean,
      @statistics_of_first_class[0].count, @statistics_of_second_class[0].count)
  end

  private def time_one_batch(list_of_classes : Array(Bool), fill_batch : Array(Bool) -> Nil, prepare : Int32 -> Nil,
                             timed : Int32 -> Nil, & : Int32, Float64 -> Nil) : Nil
    half_batch = BATCH_SIZE // 2
    half_batch.times { |slot| list_of_classes[slot] = false }
    (half_batch...BATCH_SIZE).each { |slot| list_of_classes[slot] = true }
    (BATCH_SIZE - 1).downto(1) do |slot|
      other = @generator.rand(slot + 1)
      list_of_classes[slot], list_of_classes[other] = list_of_classes[other], list_of_classes[slot]
    end
    fill_batch.call(list_of_classes)
    BATCH_SIZE.times do |slot|
      prepare.call(slot)
      started_at = Time.instant
      timed.call(slot)
      nanoseconds = (Time.instant - started_at).total_nanoseconds
      yield slot, nanoseconds
    end
  end

  # True when at least `RUNS_TO_DECIDE` runs recorded enough observations
  # (`MINIMUM_OBSERVATIONS_FOR_VERDICT` per class) and stayed under `LEAK_THRESHOLD`.
  def shows_no_leak? : Bool
    clean_run_count >= RUNS_TO_DECIDE
  end

  # Adds *nanoseconds* to the uncut statistic and to the statistic of every
  # threshold it is under. The statistics are structs, so each is read out,
  # added to and written back.
  private def record(is_second_class : Bool, nanoseconds : Float64) : Nil
    list_of_statistics = is_second_class ? @statistics_of_second_class : @statistics_of_first_class
    uncut = list_of_statistics[0]
    uncut.add(nanoseconds)
    list_of_statistics[0] = uncut
    @list_of_crop_thresholds.each_with_index do |threshold, index|
      next unless nanoseconds < threshold

      statistic = list_of_statistics[index + 1]
      statistic.add(nanoseconds)
      list_of_statistics[index + 1] = statistic
    end
  end

  private def welch_t(first : RunningStatistic, second : RunningStatistic) : Float64
    # Too few samples under a threshold say nothing either way.
    return 0.0 if first.count < MINIMUM_OBSERVATIONS_FOR_VERDICT || second.count < MINIMUM_OBSERVATIONS_FOR_VERDICT

    standard_error = Math.sqrt(first.variance / first.count + second.variance / second.count)
    return 0.0 if standard_error == 0.0

    (first.mean - second.mean) / standard_error
  end
end
